package core

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"local/panel/internal/appcatalog"
)

func TestAnalyticsCollectionExclusionsProtectActualEventAndReplayWrites(t *testing.T) {
	a, site, config := analyticsFixture(t, true)
	admin := accessUser(t, a.Store, "exclusion-admin", "admin", nil)
	limited := accessUser(t, a.Store, "exclusion-limited", "admin", []string{"sites"})
	type auth struct {
		cookie *http.Cookie
		csrf   string
	}
	call := func(method, path string, body any, credentials auth, status int) *httptest.ResponseRecorder {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Origin", a.Config.Origin)
		req.Header.Set("X-CSRF-Token", credentials.csrf)
		req.Header.Set("Content-Type", "application/json")
		if credentials.cookie != nil {
			req.AddCookie(credentials.cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, w.Code, status, w.Body.String())
		}
		return w
	}
	login := func(user identity) auth {
		resp := call("POST", "/api/login", map[string]string{"username": user.Username, "password": "access-test-password-long"}, auth{}, 200)
		var acct accountSession
		if err := json.Unmarshal(resp.Body.Bytes(), &acct); err != nil || len(resp.Result().Cookies()) != 1 || acct.CSRF == "" {
			t.Fatal("invalid authenticated fixture", err)
		}
		return auth{resp.Result().Cookies()[0], acct.CSRF}
	}
	adminAuth, limitedAuth := login(admin), login(limited)
	const endpoint = "/api/analytics/exclusions"
	call("GET", endpoint, nil, auth{}, 401)
	call("GET", endpoint, nil, limitedAuth, 403)
	analyticsReplayTestReceipt(t, a.Store)
	call("GET", endpoint, nil, adminAuth, 409)
	_, err := a.Store.DB.Exec("UPDATE app_registry_receipts SET version=? WHERE app_id='website-analytics'", appcatalog.AnalyticsCollectionExclusionsVersion)
	if err != nil {
		t.Fatal(err)
	}
	call("GET", endpoint, nil, adminAuth, 200)
	call("POST", "/api/analytics/sites/"+site.ID+"/replay-policy", analyticsReplayPolicy{SiteID: site.ID, Enabled: true, Sample: 100}, adminAuth, 200)
	event := func(path string) AnalyticsEvent {
		return AnalyticsEvent{ID: ID(), Visitor: ID(), PageID: ID(), Session: ID(), Kind: "pageview", Path: path}
	}
	const origin = "https://analytics.example"
	beacon := func(c AnalyticsConfig, src, remote string, v AnalyticsEvent) {
		t.Helper()
		body, _ := json.Marshal(v)
		req := httptest.NewRequest("POST", "/collect/analytics/event?site="+c.SiteID+"&key="+c.Key, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", src)
		req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/123.0")
		req.RemoteAddr = remote
		res := httptest.NewRecorder()
		a.ServeHTTP(res, req)
		if res.Code != 204 {
			t.Fatalf("collector returned %d: %s", res.Code, res.Body.String())
		}
	}
	count := func(table string) int {
		t.Helper()
		statement := "SELECT count(*) FROM analytics_events"
		if table == "replay" {
			statement = "SELECT count(*) FROM analytics_replay_frames"
		}
		var n int
		if err := a.Store.DB.QueryRow(statement).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	base := event("/preview/start")
	frame := base
	frame.ID, frame.Kind, frame.Path = ID(), "replay", ""
	frame.Replay = &analyticsReplayFrame{
		Width: 800, Height: 600, Tiles: [][]int{{0, 0, 1000, 1000, 0xffffff, 0}},
	}
	beacon(config, origin, "192.0.2.8:1234", base)
	beacon(config, origin, "192.0.2.8:1234", frame)
	rules := analyticsExclusions{Paths: []string{"/preview/*", "/health"}, Hosts: []string{"*.staging.example"}, CIDRs: []string{"192.0.2.54/24", "2001:db8:42::/48"}}
	call("PUT", endpoint, rules, auth{cookie: adminAuth.cookie}, 403)
	call("PUT", endpoint, rules, limitedAuth, 403)
	bad := rules
	bad.Paths = []string{"https://unrelated.example/invalid"}
	call("PUT", endpoint, bad, adminAuth, 400)
	w := call("PUT", endpoint, rules, adminAuth, 200)
	if !strings.Contains(w.Body.String(), `"192.0.2.0/24"`) {
		t.Fatal("CIDR rule was not canonicalized")
	}
	call("PUT", endpoint, rules, adminAuth, 409)

	beacon(config, origin, "198.51.100.2:1234", event("/preview%2Fsub"))
	beacon(config, origin, "198.51.100.2:1234", event("/health?check=1"))
	beacon(config, origin, "192.0.2.9:1234", event("/visible"))
	beacon(config, origin, "[2001:db8:42::1]:1234", event("/visible"))
	frame.ID = ID()
	beacon(config, origin, "198.51.100.2:1234", frame)
	if count("events") != 1 || count("replay") != 1 {
		t.Fatal("excluded events or anchored frames entered the database")
	}

	if _, err := a.Store.CreateSiteAtDomain("Exclusions other", "exclusions-other", "qa.staging.example", "", "admin"); err != nil {
		t.Fatal(err)
	}
	var otherID string
	if err := a.Store.DB.QueryRow("SELECT id FROM sites WHERE domain='qa.staging.example'").Scan(&otherID); err != nil {
		t.Fatal(err)
	}
	other, err := a.Store.saveAnalyticsConfig(t.Context(), AnalyticsConfig{SiteID: otherID, Enabled: true, Retention: 30})
	if err != nil {
		t.Fatal(err)
	}
	beacon(other, "https://qa.staging.example", "198.51.100.2:1234", event("/visible"))
	if count("events") != 1 {
		t.Fatal("global host rule did not apply to the second site")
	}
	beacon(config, origin, "198.51.100.2:1234", event("/previewer"))
	if count("events") != 2 {
		t.Fatal("directory rule excluded a matching text prefix outside its scope")
	}
	cleared := defaultAnalyticsExclusions()
	cleared.Revision = 1
	call("PUT", endpoint, cleared, adminAuth, 200)
	beacon(other, "https://qa.staging.example", "198.51.100.2:1234", event("/health"))
	if count("events") != 3 || count("replay") != 1 {
		t.Fatal("clearing rules did not resume collection or rewrote old history")
	}

	siteEndpoint := "/api/analytics/sites/" + site.ID + "/exclusions"
	otherEndpoint := "/api/analytics/sites/" + otherID + "/exclusions"
	call("GET", siteEndpoint, nil, limitedAuth, 403)
	call("GET", "/api/analytics/sites/"+ID()+"/exclusions", nil, adminAuth, 404)
	call("POST", "/api/analytics/sites/"+otherID+"/replay-policy", analyticsReplayPolicy{SiteID: otherID, Enabled: true, Sample: 100}, adminAuth, 200)
	local := analyticsExclusions{Paths: []string{"/preview/*"}, Hosts: []string{}, CIDRs: []string{"192.0.2.0/24"}}
	if _, err := a.Store.DB.Exec(`CREATE TRIGGER deny_site_exclusion_audit BEFORE INSERT ON audit_logs
		WHEN NEW.action='analytics.exclusions' AND NEW.target!='global' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	call("PUT", siteEndpoint, local, adminAuth, 503)
	if _, err := a.Store.DB.Exec("DROP TRIGGER deny_site_exclusion_audit"); err != nil {
		t.Fatal(err)
	}
	call("PUT", siteEndpoint, local, adminAuth, 200)
	call("PUT", siteEndpoint, local, adminAuth, 409)
	response := call("GET", otherEndpoint, nil, adminAuth, 200)
	var otherRule analyticsExclusions
	if err := json.Unmarshal(response.Body.Bytes(), &otherRule); err != nil || otherRule.Revision != 0 || len(otherRule.Paths) != 0 {
		t.Fatal("site rule leaked into another site", err)
	}
	beacon(config, origin, "198.51.100.2:1234", event("/preview/sub"))
	beacon(config, origin, "192.0.2.8:1234", event("/normal"))
	frame.ID = ID()
	beacon(config, origin, "198.51.100.2:1234", frame)
	otherPage := event("/preview/sub")
	beacon(other, "https://qa.staging.example", "192.0.2.8:1234", otherPage)
	otherFrame := otherPage
	otherFrame.ID, otherFrame.Kind, otherFrame.Path, otherFrame.Replay = ID(), "replay", "", frame.Replay
	beacon(other, "https://qa.staging.example", "192.0.2.8:1234", otherFrame)
	if count("events") != 4 || count("replay") != 2 {
		t.Fatal("site rules leaked across websites or changed saved history")
	}

	global := defaultAnalyticsExclusions()
	global.Revision = 2
	global.Paths = []string{"/ready"}
	call("PUT", endpoint, global, adminAuth, 200)
	beacon(config, origin, "198.51.100.2:1234", event("/ready"))
	beacon(other, "https://qa.staging.example", "198.51.100.2:1234", event("/ready"))
	if count("events") != 4 {
		t.Fatal("local rules overrode a global exclusion")
	}
	reset := defaultAnalyticsExclusions()
	reset.Revision = 1
	call("PUT", siteEndpoint, reset, adminAuth, 200)
	beacon(config, origin, "198.51.100.2:1234", event("/preview/sub"))
	if count("events") != 5 || count("replay") != 2 {
		t.Fatal("clearing one site's rules did not resume its collection")
	}
}
