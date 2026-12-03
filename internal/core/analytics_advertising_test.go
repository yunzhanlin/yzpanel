package core

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"local/panel/internal/appcatalog"
)

func TestAnalyticsAdvertisingFromCollectorAndScopedLandingLookup(t *testing.T) {
	a, site, config := analyticsFixture(t, true)
	owner := accessUser(t, a.Store, "ads-admin", "admin", nil)
	viewer := accessUser(t, a.Store, "ads-viewer", "viewer", []string{"sites"})

	login := func(user identity) string {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"username": user.Username, "password": "access-test-password-long"})
		req := httptest.NewRequest("POST", "/api/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", a.Config.Origin)
		out := httptest.NewRecorder()
		a.ServeHTTP(out, req)
		if out.Code != 200 || len(out.Result().Cookies()) != 1 {
			t.Fatal("invalid login", out.Code)
		}
		cookie := out.Result().Cookies()[0]
		return cookie.Name + "=" + cookie.Value
	}
	adminCookie, viewerCookie := login(owner), login(viewer)
	const origin = "https://analytics.example"
	route := "/api/analytics/sites/" + site.ID + "/advertising"
	call := func(path, cookie string, status int) []byte {
		t.Helper()
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Cookie", cookie)
		reply := httptest.NewRecorder()
		a.ServeHTTP(reply, req)
		if reply.Code != status {
			t.Fatal("advertising HTTP result", reply.Code, status, reply.Body.String())
		}
		return reply.Body.Bytes()
	}
	call(route, "", 401)
	call(route, viewerCookie, 403)
	analyticsReplayTestReceipt(t, a.Store)
	call(route, adminCookie, 409)
	makeEvent := func(visit, browser, path, campaign string, seq int64, utm *analyticsUTM) AnalyticsEvent {
		return AnalyticsEvent{ID: ID(), PageID: ID(), Session: visit, Visitor: browser, Kind: "pageview", Path: path,
			Referer: "https://ads.example/private?token=hidden", Campaign: campaign, UTM: utm, NavigationSeq: seq}
	}
	post := func(c AnalyticsConfig, host string, event AnalyticsEvent, code int) {
		t.Helper()
		if result := analyticsRequest(a, c, event, host); result.Code != code {
			t.Fatal("collector HTTP result", result.Code, code, result.Body.String())
		}
	}
	legacy := makeEvent(ID(), ID(), "/old", "legacy", 1, &analyticsUTM{Source: "not-yet-supported"})
	post(config, origin, legacy, 204)
	if _, err := a.Store.DB.Exec("UPDATE app_registry_receipts SET version=? WHERE app_id='website-analytics'", appcatalog.AnalyticsAdvertisingVersion); err != nil {
		t.Fatal(err)
	}
	browser, visit := ID(), ID()
	tags := &analyticsUTM{Source: " newsletter ", Medium: "email", Content: "banner-a", Term: "spring"}
	first := makeEvent(visit, browser, "/offer?account=private", "launch", 1, tags)
	later := makeEvent(visit, browser, "/checkout", "other-campaign", 2, &analyticsUTM{Source: "later-tag"})
	post(config, origin, later, 204)
	post(config, origin, first, 204)
	first.ID = ID()
	post(config, origin, first, 204)
	bad := makeEvent(ID(), ID(), "/invalid", "", 1, &analyticsUTM{Source: "bad\x00value"})
	post(config, origin, bad, 400)
	post(config, origin, makeEvent(ID(), ID(), "/unfinished", "tail", 3, tags), 204)

	if _, err := a.Store.CreateSiteAtDomain("Another", "another-ads-site", "another.example", "", "admin"); err != nil {
		t.Fatal(err)
	}
	var foreignSite string
	if err := a.Store.DB.QueryRow("SELECT id FROM sites WHERE domain='another.example'").Scan(&foreignSite); err != nil {
		t.Fatal(err)
	}
	foreign, err := a.Store.saveAnalyticsConfig(t.Context(), AnalyticsConfig{SiteID: foreignSite, Enabled: true, Retention: 30})
	if err != nil {
		t.Fatal(err)
	}
	post(foreign, "https://another.example", makeEvent(ID(), ID(), "/offer", "foreign", 1, tags), 204)

	read := func(params url.Values) analyticsAdvertisingReport {
		t.Helper()
		body := call(route+"?"+params.Encode(), adminCookie, 200)
		for _, excluded := range []string{"hidden", "private", "foreign", "later-tag", "not-yet-supported"} {
			if strings.Contains(string(body), excluded) {
				t.Fatal("private, absent or foreign data appeared", excluded, string(body))
			}
		}
		var out analyticsAdvertisingReport
		if err := json.Unmarshal(body, &out); err != nil || out.SiteID != site.ID {
			t.Fatal("report scope", out.SiteID, err)
		}
		return out
	}
	report := read(nil)
	if report.Sessions != 2 || report.Legacy != 1 || report.Unattributed != 1 || report.Pageviews != 3 {
		t.Fatal("report counts wrong", report)
	}
	filtered := read(url.Values{"source_kind": {"utm"}, "source": {"newsletter"}, "landing": {origin + "/offer?session=private#part"}})
	if filtered.Filter.Landing != "/offer" || filtered.Sessions != 1 || filtered.Visitors != 1 || filtered.Pageviews != 2 || filtered.Legacy != 0 {
		t.Fatal("landing scope or matched metrics wrong", filtered)
	}
	for key, expected := range map[string]string{"campaign": "launch", "source": "newsletter", "medium": "email",
		"content": "banner-a", "term": "spring", "landing": "/offer", "referrer": "ads.example"} {
		dimension := filtered.Dimensions[key]
		if len(dimension.Rows) != 1 || dimension.Rows[0] != (analyticsCampaignRow{Name: expected, Sessions: 1, Visitors: 1, Pageviews: 2}) {
			t.Fatal("invalid first entry dimension", key, dimension)
		}
	}
	if domain := read(url.Values{"source": {"ADS.EXAMPLE"}, "landing": {"/offer"}}); domain.Sessions != 1 || domain.Filter.Source != "ads.example" {
		t.Fatal("domain query did not match", domain)
	}
	call(route+"?landing=https%3A%2F%2Fanother.example%2Foffer", adminCookie, 400)
	call(route+"?source_kind=utm&source=newsletter&source=second", adminCookie, 400)
}
