package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAnalyticsSiteInventoryReflectsAppliedCollectionWithoutKeys(t *testing.T) {
	a, site, config := analyticsFixture(t, false)
	accessUser(t, a.Store, "analytics-admin", "admin", []string{"sites"})
	accessUser(t, a.Store, "analytics-disallowed", "admin", []string{"runtimes"})
	accessUser(t, a.Store, "analytics-viewer", "viewer", []string{"sites"})

	request := func(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Origin", a.Config.Origin)
		r.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	login := func(name string) *http.Cookie {
		t.Helper()
		w := request("POST", "/api/login", `{"username":"`+name+`","password":"access-test-password-long"}`, nil)
		if w.Code != 200 || len(w.Result().Cookies()) != 1 {
			t.Fatalf("login failed: %s, %d", name, w.Code)
		}
		return w.Result().Cookies()[0]
	}
	const path = "/api/analytics/sites"
	if w := request("GET", path, "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	for _, user := range []string{"analytics-disallowed", "analytics-viewer"} {
		if w := request("GET", path, "", login(user)); w.Code != 403 {
			t.Fatal(user, w.Code)
		}
	}
	admin := login("analytics-admin")
	check := func(mode string) {
		t.Helper()
		w := request("GET", path, "", admin)
		if w.Code != 200 || strings.Contains(w.Body.String(), config.Key) || strings.Contains(w.Body.String(), "127.0.0.1") {
			t.Fatal("unexpected inventory response", w.Code, w.Body)
		}
		var out struct {
			Sites []analyticsSiteInventoryRow
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Sites) != 1 || out.Sites[0].ID != site.ID || out.Sites[0].Mode != mode {
			t.Fatal("unexpected inventory status", out, err)
		}
	}
	check("off")
	if _, err := a.Store.DB.Exec("UPDATE analytics_config SET enabled=1 WHERE site_id=?", site.ID); err != nil {
		t.Fatal(err)
	}
	check("inconsistent")
	for _, next := range []struct {
		inject bool
		mode   string
	}{{false, "manual"}, {true, "automatic"}} {
		site.Settings.AnalyticsEndpoint = a.Config.Listen
		site.Settings.AnalyticsInjectHTML = next.inject
		settings, err := json.Marshal(site.Settings)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Store.DB.Exec("UPDATE sites SET settings_json=? WHERE id=?", string(settings), site.ID); err != nil {
			t.Fatal(err)
		}
		check(next.mode)
	}
}
