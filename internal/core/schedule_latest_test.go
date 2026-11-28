package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func latestHistoryHTTP(t *testing.T, s *Store) (func(string, string, *http.Cookie) *httptest.ResponseRecorder, *http.Cookie) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("latest-history-test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, ID(), "admin", hash, Now()); err != nil {
		t.Fatal(err)
	}
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing-latest-history-executor"})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, cookie *http.Cookie) *httptest.ResponseRecorder {
		body := ""
		if path == "/api/login" {
			body = `{"username":"admin","password":"latest-history-test-password"}`
		}
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	w := request("POST", "/api/login", nil)
	if w.Code != 200 || len(w.Result().Cookies()) == 0 {
		t.Fatal(w.Code, w.Body.String())
	}
	return request, w.Result().Cookies()[0]
}

func TestScheduleHistoryPagesAreTaskBoundAndStableAfterNewCommits(t *testing.T) {
	s := testStore(t)
	now := time.Now().UTC()
	quiet, busy := statisticsSchedule(t, s, now), statisticsSchedule(t, s, now)
	ids := []string{}
	for i := 0; i < 201; i++ {
		id := ID()
		ids = append(ids, id)
		if _, e := s.DB.Exec(`INSERT INTO schedule_runs(id,schedule_id,schedule_name,trigger,state,scheduled_for,finished_at,created_at) VALUES(?,?,?,'scheduled','failed',?,?,?)`, id, quiet.ID, quiet.Name, now.Unix()-int64(i), now.Unix()-int64(i), Now()); e != nil {
			t.Fatal(e)
		}
	}
	for i := 0; i < 120; i++ {
		insertStatisticsRun(t, s, busy, "succeeded", now.Unix()+int64(i), now.Unix()+int64(i), now.Unix()+int64(i)+1)
	}
	before := statisticsRunSnapshot(t, s)
	request, cookie := latestHistoryHTTP(t, s)
	read := func(cursor string) ScheduleRunPage {
		path := "/api/schedules/" + quiet.ID + "/runs?limit=100"
		if cursor != "" {
			path += "&before=" + cursor
		}
		w := request("GET", path, cookie)
		var page ScheduleRunPage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || page.Order != "submission_desc" {
			t.Fatal(w.Code, w.Body.String())
		}
		return page
	}
	first := read("")
	if len(first.Runs) != 100 || first.Runs[0].ID != ids[200] || first.NextBefore != ids[101] {
		t.Fatal("wrong head/cursor", first)
	}
	if !reflect.DeepEqual(before, statisticsRunSnapshot(t, s)) {
		t.Fatal("page read rewrote history")
	}
	newID := ID()
	if _, e := s.DB.Exec(`INSERT INTO schedule_runs(id,schedule_id,schedule_name,trigger,state,scheduled_for,created_at) VALUES(?,?,?,'manual','queued',1,?)`, newID, quiet.ID, quiet.Name, Now()); e != nil {
		t.Fatal(e)
	}
	seen := map[string]bool{}
	for _, r := range first.Runs {
		seen[r.ID] = true
	}
	for _, page := range []ScheduleRunPage{read(first.NextBefore), read(ids[1])} {
		for _, r := range page.Runs {
			if r.ScheduleID != quiet.ID || seen[r.ID] || r.ID == newID {
				t.Fatal("duplicate/foreign/new head leaked into older pages", r)
			}
			seen[r.ID] = true
		}
	}
	if len(seen) != 201 {
		t.Fatal("older history omitted", len(seen))
	}
	last := read(ids[1])
	if len(last.Runs) != 1 || last.Runs[0].ID != ids[0] || last.NextBefore != "" {
		t.Fatal("wrong final page", last)
	}
	current := read("")
	if current.Runs[0].ID != newID {
		t.Fatal("newly committed overdue run missing from head")
	}
	global, e := s.ScheduleRuns(1)
	if e != nil || len(global) != 1 || global[0].ID != newID {
		t.Fatal("global log still ordered by old due time", global, e)
	}
}

func TestScheduleHistoryHTTPValidationAndAuthorization(t *testing.T) {
	s := testStore(t)
	v := statisticsSchedule(t, s, time.Now())
	other := statisticsSchedule(t, s, time.Now())
	insertStatisticsRun(t, s, other, "succeeded", 1, 2, 3)
	foreign, e := s.ScheduleRunsFor(t.Context(), other.ID, 1, "")
	if e != nil {
		t.Fatal(e)
	}
	request, cookie := latestHistoryHTTP(t, s)
	base := "/api/schedules/" + v.ID + "/runs"
	if w := request("GET", base, nil); w.Code != 401 {
		t.Fatal("anonymous task history accepted", w.Code)
	}
	for _, q := range []string{"limit=0", "limit=-1", "limit=501", "limit=oops", "limit=1&limit=2", "before=", "before=bad", "before=" + ID() + "&before=" + ID(), "unknown=1"} {
		if w := request("GET", base+"?"+q, cookie); w.Code != 400 {
			t.Fatal(q, w.Code, w.Body.String())
		}
	}
	for _, path := range []string{"/api/schedules/" + ID() + "/runs", base + "?before=" + foreign.Runs[0].ID} {
		if w := request("GET", path, cookie); w.Code != 404 {
			t.Fatal("foreign/missing cursor accepted", path, w.Code)
		}
	}
	if _, e = s.DB.Exec(`UPDATE schedules SET deleted_at=1 WHERE id=?`, v.ID); e != nil {
		t.Fatal(e)
	}
	if w := request("GET", base, cookie); w.Code != 404 {
		t.Fatal("deleted task exposed", w.Code)
	}
	var adminID string
	if e = s.DB.QueryRow(`SELECT id FROM users WHERE username='admin'`).Scan(&adminID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(`INSERT INTO app_user_roles VALUES(?,'viewer','[]')`, adminID); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{"/api/schedules", base, "/api/schedules/" + other.ID + "/runs"} {
		if w := request("GET", path, cookie); w.Code != 403 {
			t.Fatal("viewer read protected history", path, w.Code)
		}
	}
}

func TestScheduleHistoryCancellationAndFailureReturnNoPartialSnapshot(t *testing.T) {
	s := testStore(t)
	v := statisticsSchedule(t, s, time.Now())
	insertStatisticsRun(t, s, v, "failed", 1, 2, 3)
	before := statisticsRunSnapshot(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if items, latest, e := s.SchedulesWithLatest(ctx); !errors.Is(e, context.Canceled) || items != nil || latest != nil {
		t.Fatal("cancelled snapshot returned partial state", items, latest, e)
	}
	if _, e := s.ScheduleRunsFor(ctx, v.ID, 100, ""); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if _, e := s.ScheduleRunsFor(t.Context(), ID(), 100, ""); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(before, statisticsRunSnapshot(t, s)) {
		t.Fatal("cancellation changed history")
	}
	if _, e := s.DB.Exec(`DROP TABLE schedule_runs`); e != nil {
		t.Fatal(e)
	}
	if items, latest, e := s.SchedulesWithLatest(t.Context()); e == nil || items != nil || latest != nil {
		t.Fatal("failed history read returned a partial successful list", items, latest, e)
	}
}

func TestScheduleHistoryLargeSnapshotPreservesSchemaAndAllTimes(t *testing.T) {
	s := testStore(t)
	now := time.Now()
	plans := []Schedule{}
	for i := 0; i < 30; i++ {
		plans = append(plans, statisticsSchedule(t, s, now))
	}
	tx, e := s.DB.Begin()
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 12000; i++ {
		v := plans[i%len(plans)]
		if _, e = tx.Exec(`INSERT INTO schedule_runs(id,schedule_id,schedule_name,trigger,state,scheduled_for,finished_at,created_at) VALUES(?,?,?,'scheduled','succeeded',?,?,?)`, ID(), v.ID, v.Name, now.Unix()-int64(i), now.Unix()+int64(i), Now()); e != nil {
			tx.Rollback()
			t.Fatal(e)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	before := statisticsRunSnapshot(t, s)
	var version int
	s.DB.QueryRow(`SELECT max(version) FROM schema_migrations`).Scan(&version)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	items, latest, e := s.SchedulesWithLatest(ctx)
	if e != nil || len(items) != 30 || len(latest) != 30 {
		t.Fatal(len(items), len(latest), e)
	}
	for _, v := range plans {
		if latest[v.ID] == nil || latest[v.ID].State != "succeeded" {
			t.Fatal("lost plan", v.ID)
		}
	}
	t.Logf("actual SQLite: plans=30 rows=12000 snapshot=%s; no production-capacity extrapolation", time.Since(start))
	var after int
	s.DB.QueryRow(`SELECT max(version) FROM schema_migrations`).Scan(&after)
	if after != version || !reflect.DeepEqual(before, statisticsRunSnapshot(t, s)) {
		t.Fatal(fmt.Sprint("read changed schema/times ", version, " -> ", after))
	}
}

func TestScheduleLatestSnapshotHTTPBeyondRecentWindow(t *testing.T) {
	s := testStore(t)
	now := time.Date(2026, 11, 21, 8, 0, 0, 0, time.UTC)
	quiet, busy, never := statisticsSchedule(t, s, now), statisticsSchedule(t, s, now), statisticsSchedule(t, s, now)
	insertStatisticsRun(t, s, quiet, "failed", now.AddDate(0, 0, -20).Unix(), now.AddDate(0, 0, -20).Unix()+1, now.AddDate(0, 0, -20).Unix()+2)

	// A newly committed overdue attempt keeps its original due time; wall-clock
	// sorting would incorrectly conceal it behind the old completed attempt.
	latest := ID()
	if _, err := s.DB.Exec(`INSERT INTO schedule_runs(id,schedule_id,schedule_name,trigger,state,scheduled_for,log,created_at) VALUES(?,?,?,'scheduled','queued',?,'secret-test-output',?)`, latest, quiet.ID, quiet.Name, now.AddDate(0, 0, -30).Unix(), Now()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 130; i++ {
		insertStatisticsRun(t, s, busy, "succeeded", now.Unix()+int64(i), now.Unix()+int64(i), now.Unix()+int64(i)+1)
	}
	recent, err := s.ScheduleRuns(100)
	if err != nil || len(recent) != 100 {
		t.Fatal(len(recent), err)
	}
	for _, run := range recent {
		if run.ScheduleID == quiet.ID {
			t.Fatal("fixture no longer demonstrates bounded-log omission")
		}
	}
	before := statisticsRunSnapshot(t, s)
	request, cookie := latestHistoryHTTP(t, s)
	if w := request("GET", "/api/schedules", nil); w.Code != 401 {
		t.Fatal("anonymous list accepted", w.Code)
	}
	w := request("GET", "/api/schedules", cookie)
	var out struct {
		Schedules []Schedule `json:"schedules"`
		Latest    map[string]*struct {
			ID           string `json:"id"`
			ScheduleID   string `json:"schedule_id"`
			State        string `json:"state"`
			ScheduledFor int64  `json:"scheduled_for"`
		} `json:"latest_runs"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	if len(out.Schedules) != 3 || len(out.Latest) != 3 || out.Latest[quiet.ID] == nil || out.Latest[quiet.ID].ID != latest || out.Latest[quiet.ID].State != "queued" || out.Latest[quiet.ID].ScheduleID != quiet.ID || out.Latest[quiet.ID].ScheduledFor != now.AddDate(0, 0, -30).Unix() {
		t.Fatalf("latest per-task attempt missing or reconstructed from bounded/due-sorted log: %s", w.Body.String())
	}
	if value, ok := out.Latest[never.ID]; !ok || value != nil {
		t.Fatal("never-run task not explicitly represented", out.Latest)
	}
	if strings.Contains(w.Body.String(), "secret-test-output") {
		t.Fatal("list projection leaked run output")
	}
	if !reflect.DeepEqual(before, statisticsRunSnapshot(t, s)) {
		t.Fatal("read changed historical execution records")
	}
}
