package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAnalyticsSiteSummaryCountsBySiteAndEnforcesInventoryScope(t *testing.T) {
	server, first, _ := analyticsFixture(t, true)
	store := server.Store
	newSite := func(slug string) string {
		t.Helper()
		if _, err := store.CreateSiteAtDomain(slug, slug, slug+".example.test", "", "admin"); err != nil {
			t.Fatal(err)
		}
		var id string
		if err := store.DB.QueryRow("SELECT id FROM sites WHERE slug=?", slug).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	second, archived := newSite("summary-second"), newSite("summary-archived")
	if _, err := store.DB.Exec("UPDATE sites SET status='archived' WHERE id=?", archived); err != nil {
		t.Fatal(err)
	}

	admin := accessUser(t, store, "summary-admin", "admin", []string{"sites"})
	owner := accessUser(t, store, "summary-owner", "admin", []string{"sites"})
	scope, _ := json.Marshal([]string{first.ID})
	if _, err := store.DB.Exec("UPDATE app_user_roles SET site_ids=? WHERE user_id=?", string(scope), owner.ID); err != nil {
		t.Fatal(err)
	}
	httpCall := func(method, route, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, route, strings.NewReader(body))
		r.Header.Set("Origin", server.Config.Origin)
		r.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		return w
	}
	auth := func(user identity) *http.Cookie {
		t.Helper()
		w := httpCall("POST", "/api/login", `{"username":"`+user.Username+`","password":"access-test-password-long"}`, nil)
		if w.Code != 200 || len(w.Result().Cookies()) != 1 {
			t.Fatal("fixture login failed", w.Code)
		}
		return w.Result().Cookies()[0]
	}
	adminCookie, ownerCookie := auth(admin), auth(owner)
	from := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
	to := from.Add(2 * time.Hour)
	for _, row := range []struct {
		site, kind string
		when       time.Time
	}{
		{first.ID, "pageview", from},
		{first.ID, "pageview", from.Add(time.Minute)},
		{first.ID, "pageview", from.Add(time.Hour)},
		{first.ID, "engagement", from},
		{first.ID, "pageview", to},
		{second, "pageview", from},
		{archived, "pageview", from},
	} {
		if _, err := store.DB.Exec("INSERT INTO analytics_events VALUES(?,?,?,?,?,?,?,?,?)", row.site, ID(), row.when.Unix(),
			"fixture-retained-visitor", ID(), row.kind, "/", "fixture-network", "{}"); err != nil {
			t.Fatal(err)
		}
	}
	const path = "/api/analytics/sites/summary"
	query := url.Values{"from": {from.Format(time.RFC3339)}, "to": {to.Format(time.RFC3339)}}
	route := path + "?" + query.Encode()
	if w := httpCall("GET", route, "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := httpCall("GET", path+"?from="+url.QueryEscape(from.Format(time.RFC3339)), "", adminCookie); w.Code != 400 {
		t.Fatal(w.Code)
	}
	read := func(cookie *http.Cookie) analyticsFleetSummary {
		t.Helper()
		w := httpCall("GET", route, "", cookie)
		var result analyticsFleetSummary
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || w.Header().Get("Cache-Control") != "private, no-store" ||
			strings.Contains(w.Body.String(), archived) || strings.Contains(w.Body.String(), "fixture-retained-visitor") {
			t.Fatal("summary returned unexpected or private data", w.Code)
		}
		return result
	}
	all := read(adminCookie)
	if !all.From.Equal(from) || !all.To.Equal(to) || all.Granularity != "hour" ||
		all.PV != 4 || all.UV != 2 || len(all.Sites) != 2 || len(all.Trend) != 2 ||
		all.Trend[0].PV != 3 || all.Trend[0].UV != 2 || all.Trend[1].PV != 1 || all.Trend[1].UV != 1 {
		t.Fatal("incorrect all-site summary", all)
	}
	scoped := read(ownerCookie)
	if scoped.PV != 3 || scoped.UV != 1 || len(scoped.Sites) != 1 || scoped.Sites[0].SiteID != first.ID ||
		len(scoped.Trend) != 2 || scoped.Trend[0].PV != 2 || scoped.Trend[0].UV != 1 {
		t.Fatal("summary exceeded the account's assigned sites", scoped)
	}
	if w := httpCall("GET", "/api/analytics/sites/"+first.ID+"/report", "", ownerCookie); w.Code != 200 {
		t.Fatal("assigned site unexpectedly unavailable", w.Code)
	}
	if w := httpCall("GET", "/api/analytics/sites/"+second+"/report", "", ownerCookie); w.Code != 403 {
		t.Fatal("the summary's assigned-site scope was not enforced on its detail endpoint", w.Code)
	}
}
