package core

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"local/panel/internal/appcatalog"
)

func TestAnalyticsSavedFunnelsHTTPRevisionScopeAndSecondBoundary(t *testing.T) {
	a, site, _ := analyticsFixture(t, true)
	admin := accessUser(t, a.Store, "funnels-admin", "admin", nil)
	viewer := accessUser(t, a.Store, "funnels-viewer", "viewer", []string{"sites"})
	type auth struct {
		cookie *http.Cookie
		csrf   string
	}
	call := func(method, path string, payload any, credentials auth, status int) []byte {
		t.Helper()
		var body bytes.Buffer
		if payload != nil {
			if err := json.NewEncoder(&body).Encode(payload); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, &body)
		req.Header.Set("Origin", a.Config.Origin)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", credentials.csrf)
		if credentials.cookie != nil {
			req.AddCookie(credentials.cookie)
		}
		reply := httptest.NewRecorder()
		a.ServeHTTP(reply, req)
		if reply.Code != status {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, reply.Code, status, reply.Body.String())
		}
		return reply.Body.Bytes()
	}
	login := func(user identity) auth {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"username": user.Username, "password": "access-test-password-long"})
		req := httptest.NewRequest("POST", "/api/login", bytes.NewReader(body))
		req.Header.Set("Origin", a.Config.Origin)
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		a.ServeHTTP(res, req)
		var session accountSession
		cookies := res.Result().Cookies()
		if err := json.Unmarshal(res.Body.Bytes(), &session); err != nil || res.Code != 200 || len(cookies) != 1 || session.CSRF == "" {
			t.Fatal("login response invalid", res.Code, err)
		}
		return auth{cookies[0], session.CSRF}
	}
	adminAuth, viewerAuth := login(admin), login(viewer)
	path := "/api/analytics/sites/" + site.ID + "/funnels"
	id := ID()
	target := path + "/" + id
	revision := int64(0)
	draft := analyticsSavedFunnelRequest{Name: "结账", Steps: []string{"/offer", "/checkout", "/done"}, WindowSeconds: 7, Revision: &revision}

	analyticsReplayTestReceipt(t, a.Store)
	for _, version := range []string{appcatalog.AnalyticsAdvertisingVersion, appcatalog.AnalyticsSavedFunnelsVersion} {
		if _, err := a.Store.DB.Exec("UPDATE app_registry_receipts SET version=? WHERE app_id='website-analytics'", version); err != nil {
			t.Fatal(err)
		}
		if version == appcatalog.AnalyticsAdvertisingVersion {
			call("GET", path, nil, adminAuth, 409)
		}
	}
	call("GET", path, nil, auth{}, 401)
	call("GET", path, nil, viewerAuth, 403)
	call("PUT", target, draft, auth{cookie: adminAuth.cookie}, 403)

	if _, err := a.Store.CreateSiteAtDomain("Other", "other-funnels-site", "funnels-other.example", "", "admin"); err != nil {
		t.Fatal(err)
	}
	var other string
	if err := a.Store.DB.QueryRow("SELECT id FROM sites WHERE domain='funnels-other.example'").Scan(&other); err != nil {
		t.Fatal(err)
	}
	otherPath := "/api/analytics/sites/" + other + "/funnels"
	original := call("PUT", target, draft, adminAuth, 201)
	if repeated := call("PUT", target, draft, adminAuth, 200); !bytes.Equal(original, repeated) {
		t.Fatal("lost create response retry changed the saved definition")
	}
	call("PUT", path+"/"+ID(), draft, adminAuth, 409)
	if read := call("GET", otherPath, nil, adminAuth, 200); string(bytes.TrimSpace(read)) != "[]" {
		t.Fatal("saved funnel appeared on another site", string(read))
	}
	call("GET", otherPath+"/"+id+"/report", nil, adminAuth, 404)
	call("PUT", otherPath+"/"+id, draft, adminAuth, 201)

	start := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	for _, seconds := range []int64{7, 8} {
		visitor, session := ID(), ID()
		funnelEvent(t, a.Store, site.ID, visitor, session, ID(), "/offer", start.Unix())
		funnelEvent(t, a.Store, site.ID, visitor, session, ID(), "/checkout", start.Unix()+3)
		funnelEvent(t, a.Store, site.ID, visitor, session, ID(), "/done", start.Unix()+seconds)
	}
	dateRange := url.Values{"from": {start.Format(time.RFC3339)}, "to": {start.Add(time.Minute).Format(time.RFC3339)}}.Encode()
	reportPath := target + "/report?" + dateRange
	reportAt := func(window int, rev int64, completed int) {
		t.Helper()
		raw := call("GET", reportPath, nil, adminAuth, 200)
		var out analyticsSavedFunnelResult
		if err := json.Unmarshal(raw, &out); err != nil || out.SiteID != site.ID || out.Definition.ID != id ||
			out.Definition.Revision != rev || out.Definition.WindowSeconds != window || out.Report.CompletedSessions != completed ||
			out.Report.SampledPageviews != 6 || len(out.Report.Steps) != 3 || out.Report.Steps[2].Sessions != completed {
			t.Fatal("incorrect saved report", string(raw), err)
		}
	}
	reportAt(7, 1, 1)
	call("GET", reportPath+"&step=/other", nil, adminAuth, 400)
	revision = 1
	draft.WindowSeconds = 8
	call("PUT", target, draft, adminAuth, 200)
	call("PUT", target, draft, adminAuth, 409)
	call("DELETE", target+"?revision=1", nil, adminAuth, 409)
	reportAt(8, 2, 2)
	call("DELETE", target+"?revision=2", nil, adminAuth, 200)
	call("DELETE", target+"?revision=2", nil, adminAuth, 200)
	call("GET", reportPath, nil, adminAuth, 404)
	call("GET", otherPath+"/"+id+"/report?"+dateRange, nil, adminAuth, 200)
	var count int
	if err := a.Store.DB.QueryRow("SELECT count(*) FROM analytics_events WHERE site_id=?", site.ID).Scan(&count); err != nil || count != 6 {
		t.Fatal("definition deletion changed stored events", count, err)
	}
}
