package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAnalyticsRetentionPreviewAndCleanupProtectSiteAndRecentRows(t *testing.T) {
	server, site, _ := analyticsFixture(t, false)
	store := server.Store
	if _, err := store.CreateSiteAtDomain("Other", "retention-other", "retention-other.example", "", "admin"); err != nil {
		t.Fatal(err)
	}
	var other string
	if err := store.DB.QueryRow("SELECT id FROM sites WHERE slug='retention-other'").Scan(&other); err != nil {
		t.Fatal(err)
	}
	accessUser(t, store, "retention-admin", "admin", nil)
	accessUser(t, store, "retention-reader", "admin", []string{"sites"})
	accessUser(t, store, "retention-viewer", "viewer", []string{"sites"})
	request := func(method, path, body, csrf string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", server.Config.Origin)
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		return w
	}
	login := func(username string) (string, *http.Cookie) {
		w := request("POST", "/api/login", `{"username":"`+username+`","password":"access-test-password-long"}`, "", nil)
		var session accountSession
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &session) != nil || len(w.Result().Cookies()) != 1 {
			t.Fatal("fixture login failed", w.Code)
		}
		return session.CSRF, w.Result().Cookies()[0]
	}
	adminCSRF, admin := login("retention-admin")
	readerCSRF, reader := login("retention-reader")
	viewerCSRF, viewer := login("retention-viewer")
	now := time.Now()
	for _, row := range []struct {
		site string
		age  time.Duration
	}{{site.ID, 40 * 24 * time.Hour}, {site.ID, time.Hour}, {other, 40 * 24 * time.Hour}} {
		at := now.Add(-row.age)
		if _, err := store.DB.Exec(`INSERT INTO analytics_events VALUES(?,?,?,?,?,'pageview','/','hash',?)`,
			row.site, ID(), at.Unix(), ID(), ID(), `{"title":"测试"}`); err != nil {
			t.Fatal(err)
		}
		if _, err := store.DB.Exec(`INSERT INTO analytics_replay_frames VALUES(?,?,?,?,'/',?,?)`,
			row.site, ID(), ID(), ID(), at.UnixMilli(), []byte{1, 2, 3}); err != nil {
			t.Fatal(err)
		}
	}
	path := "/api/analytics/sites/" + site.ID + "/retention"
	if got := request("GET", path, "", "", nil).Code; got != 401 {
		t.Fatal("unauthenticated storage read", got)
	}
	var info analyticsRetentionUsage
	if got := request("GET", path, "", "", viewer).Code; got != 403 {
		t.Fatal("viewer unexpectedly bypassed existing statistics permissions", got)
	}
	w := request("GET", path, "", "", reader)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &info) != nil || info.SiteID != site.ID || info.CanClean ||
		info.Events.Count != 2 || info.Events.Bytes != 2*int64(len(`{"title":"测试"}`)) || info.Events.Expired != 1 ||
		info.Replay.Count != 2 || info.Replay.Bytes != 6 || info.Replay.Expired != 1 {
		t.Fatal(w.Code, info)
	}
	post := func(revision int64, stamp int64) string {
		data, _ := json.Marshal(analyticsRetentionCleanup{Revision: &revision, AsOf: stamp})
		return string(data)
	}
	body := post(info.Revision, info.AsOf)
	for _, attempt := range []struct {
		body, csrf string
		cookie     *http.Cookie
		status     int
	}{
		{body, "", admin, 403},
		{body, viewerCSRF, viewer, 403},
		{body, readerCSRF, reader, 403},
		{post(info.Revision+1, info.AsOf), adminCSRF, admin, 409},
		{post(info.Revision, info.AsOf-601), adminCSRF, admin, 409},
		{post(info.Revision, info.AsOf+600), adminCSRF, admin, 409},
	} {
		if got := request("POST", path, attempt.body, attempt.csrf, attempt.cookie).Code; got != attempt.status {
			t.Fatal("unsafe cleanup accepted", got, attempt.status)
		}
	}
	if _, err := store.DB.Exec(`CREATE TRIGGER reject_retention_audit BEFORE INSERT ON audit_logs
		WHEN NEW.action='analytics.retention.cleanup' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if got := request("POST", path, body, adminCSRF, admin).Code; got != 503 {
		t.Fatal("cleanup committed without an audit", got)
	}
	if _, err := store.DB.Exec("DROP TRIGGER reject_retention_audit"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int64{1, 0} {
		var result map[string]int64
		w := request("POST", path, body, adminCSRF, admin)
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil ||
			result["events_removed"] != want || result["replay_removed"] != want {
			t.Fatal(w.Code, result)
		}
	}
	var recent, foreign, replay, audit, budget int
	err := store.DB.QueryRow(`SELECT
		(SELECT count(*) FROM analytics_events WHERE site_id=?1 AND received>?2),
		(SELECT count(*) FROM analytics_events WHERE site_id=?3),
		(SELECT count(*) FROM analytics_replay_frames),
		(SELECT count(*) FROM audit_logs WHERE action='analytics.retention.cleanup' AND target=?1),
		(SELECT events FROM analytics_budget WHERE id=1)`, site.ID, now.Add(-2*time.Hour).Unix(), other).
		Scan(&recent, &foreign, &replay, &audit, &budget)
	if err != nil || recent != 1 || foreign != 1 || replay != 2 || audit != 1 || budget != 2 {
		t.Fatal(recent, foreign, replay, audit, budget, err)
	}
}
