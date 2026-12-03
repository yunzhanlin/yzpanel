package core

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"local/panel/internal/appcatalog"
)

func TestAnalyticsDashboardHTTPProfilePermissionsAndCollectedMetrics(t *testing.T) {
	a, site, collector := analyticsFixture(t, true)
	admin := accessUser(t, a.Store, "board-admin", "admin", nil)
	viewer := accessUser(t, a.Store, "board-viewer", "viewer", []string{"sites"})
	type auth struct {
		cookie *http.Cookie
		csrf   string
	}
	call := func(method, path, body string, credentials auth, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Origin", a.Config.Origin)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", credentials.csrf)
		if credentials.cookie != nil {
			req.AddCookie(credentials.cookie)
		}
		out := httptest.NewRecorder()
		a.ServeHTTP(out, req)
		if out.Code != status {
			t.Fatalf("%s %s status = %d, want %d: %s", method, path, out.Code, status, out.Body)
		}
		return out
	}
	login := func(user identity) auth {
		t.Helper()
		body, err := json.Marshal(map[string]string{"username": user.Username, "password": "access-test-password-long"})
		if err != nil {
			t.Fatal(err)
		}
		out := call("POST", "/api/login", string(body), auth{}, 200)
		var session accountSession
		if err := json.Unmarshal(out.Body.Bytes(), &session); err != nil || len(out.Result().Cookies()) != 1 || session.CSRF == "" {
			t.Fatal("login response invalid", err)
		}
		return auth{out.Result().Cookies()[0], session.CSRF}
	}
	owner, observer := login(admin), login(viewer)
	path := "/api/analytics/sites/" + site.ID + "/dashboard"
	draft := `{"title":"  品牌站实时数据  ","window_hours":1,"refresh_seconds":60,"revision":0}`
	analyticsReplayTestReceipt(t, a.Store)
	version := func(v string) {
		t.Helper()
		if _, err := a.Store.DB.Exec("UPDATE app_registry_receipts SET version=? WHERE app_id='website-analytics'", v); err != nil {
			t.Fatal(err)
		}
	}
	version(appcatalog.AnalyticsSavedFunnelsVersion)
	call("GET", path, "", owner, 409)
	call("GET", path+"/report", "", owner, 409)
	version(appcatalog.AnalyticsDashboardVersion)
	call("GET", path+"/report", "", auth{}, 401)
	call("GET", path+"/report", "", observer, 403)
	call("PUT", path, draft, auth{cookie: owner.cookie}, 403)
	call("PUT", path, strings.Replace(draft, `"refresh_seconds":60`, `"refresh_seconds":1`, 1), owner, 400)
	if _, err := a.Store.CreateSiteAtDomain("Other", "other-board-site", "other-board.example", "", admin.Username); err != nil {
		t.Fatal(err)
	}
	var other string
	if err := a.Store.DB.QueryRow("SELECT id FROM sites WHERE domain='other-board.example'").Scan(&other); err != nil {
		t.Fatal(err)
	}
	original := call("PUT", path, draft, owner, 200)
	retry := call("PUT", path, draft, owner, 200)
	if !bytes.Equal(original.Body.Bytes(), retry.Body.Bytes()) {
		t.Fatal("retry changed the response after a successful save")
	}
	call("PUT", path, strings.Replace(draft, "品牌站", "旧标签", 1), owner, 409)
	otherPath := "/api/analytics/sites/" + other + "/dashboard"
	otherData := call("GET", otherPath, "", owner, 200)
	var otherProfile analyticsDashboardProfile
	if err := json.Unmarshal(otherData.Body.Bytes(), &otherProfile); err != nil || otherProfile.Title != "" || otherProfile.Revision != 0 || otherProfile.WindowHours != 24 {
		t.Fatal("unexpected cross-site profile", otherData.Body, err)
	}
	var audits int
	if err := a.Store.DB.QueryRow("SELECT count(*) FROM audit_logs WHERE action='analytics.dashboard.save' AND target=?", site.ID).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("expected one audited save", audits, err)
	}

	visitor, session := ID(), ID()
	for _, event := range []AnalyticsEvent{
		{ID: ID(), Visitor: visitor, Session: session, PageID: ID(), Kind: "pageview", Path: "/offer?ref=private-query", Referer: "https://referral.example/secret"},
		{ID: ID(), Visitor: visitor, Session: session, PageID: ID(), Kind: "pageview", Path: "/offer"},
		{ID: ID(), Visitor: ID(), Session: ID(), PageID: ID(), Kind: "pageview", Path: "/done"},
		{ID: ID(), Visitor: ID(), Session: ID(), PageID: ID(), Kind: "performance", Path: "/vitals", FCP: 130},
	} {
		if out := analyticsRequest(a, collector, event, "https://analytics.example"); out.Code != 204 {
			t.Fatal("collection failed", out.Code, out.Body)
		}
	}
	// The report's upper second is exclusive, as in existing analytics reports.
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
	out := call("GET", path+"/report", "", owner, 200)
	var report analyticsDashboardReport
	if err := json.Unmarshal(out.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if out.Header().Get("Cache-Control") != "private, no-store" || report.Profile.SiteID != site.ID || report.Profile.Title != "品牌站实时数据" ||
		report.Profile.Revision != 1 || report.Profile.RefreshSeconds != 60 || report.To.Sub(report.From) != time.Hour ||
		report.Views != 3 || report.Visitors != 2 || report.Sessions != 2 || report.Active != 2 || report.Partial ||
		len(report.Trend) != 12 || len(report.Pages) != 2 || report.Pages[0] != (analyticsDimension{"/offer", 2}) ||
		len(report.Sources) != 2 || report.Sources[0] != (analyticsDimension{"Direct", 2}) ||
		report.Sources[1] != (analyticsDimension{"referral.example", 1}) {
		t.Fatal("dashboard data differs from collected visits", out.Body)
	}
	if body := out.Body.String(); strings.Contains(body, "private-query") || strings.Contains(body, "secret") || strings.Contains(body, visitor) {
		t.Fatal("dashboard leaked per-event data")
	}
	empty := call("GET", otherPath+"/report", "", owner, 200)
	var otherReport analyticsDashboardReport
	if err := json.Unmarshal(empty.Body.Bytes(), &otherReport); err != nil || otherReport.Views != 0 || otherReport.Active != 0 || otherReport.Profile.SiteID != other {
		t.Fatal("unexpected cross-site report", empty.Body, err)
	}

	// The new signed receipt keeps the old funnel and advertising entry points.
	call("GET", "/api/analytics/sites/"+site.ID+"/funnels", "", owner, 200)
	call("GET", "/api/analytics/sites/"+site.ID+"/advertising", "", owner, 200)
}
