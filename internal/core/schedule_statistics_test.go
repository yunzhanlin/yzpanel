package core

import (
	"context"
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

func statisticsSchedule(t *testing.T, s *Store, now time.Time) Schedule {
	t.Helper()
	v, err := s.CreateSchedule(Schedule{Name: "QA统计-" + ID(), Kind: "admin_script", TargetID: strings.Repeat("0", 32), Script: "echo statistics-fixture", TimeoutSeconds: 1, ScheduleType: "daily", Timezone: "UTC", RetentionCount: 1, Enabled: false}, "admin", now)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func insertStatisticsRun(t *testing.T, s *Store, v Schedule, state string, due, start, finish int64) {
	t.Helper()
	if _, err := s.DB.Exec(`INSERT INTO schedule_runs(id,schedule_id,schedule_name,trigger,state,scheduled_for,started_at,finished_at,created_at) VALUES(?,?,?,'scheduled',?,?,?,?,?)`, ID(), v.ID, v.Name, state, due, start, finish, Now()); err != nil {
		t.Fatal(err)
	}
}
func statisticsRunSnapshot(t *testing.T, s *Store) []string {
	t.Helper()
	rows, err := s.DB.Query(`SELECT id,state,scheduled_for,started_at,finished_at,log FROM schedule_runs ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id, state, log string
		var due, start, finish int64
		if err := rows.Scan(&id, &state, &due, &start, &finish, &log); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s|%s|%d|%d|%d|%s", id, state, due, start, finish, log))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestScheduleStatisticsUsesAllRecordsActualCompletionAndPreservesHistory(t *testing.T) {
	s := testStore(t)
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	v := statisticsSchedule(t, s, now)
	for i := 0; i < 600; i++ {
		state := "succeeded"
		if i >= 360 {
			state = "failed"
		}
		if i >= 560 {
			state = "skipped"
		}
		at := now.Unix() - 4000 - int64(i)
		start := at - 2
		if state == "skipped" {
			start = 0
		}
		insertStatisticsRun(t, s, v, state, at-5, start, at)
	}
	weekStart := time.Date(2026, 10, 18, 0, 0, 0, 0, time.UTC).Unix()
	insertStatisticsRun(t, s, v, "succeeded", now.AddDate(0, 0, -60).Unix(), now.Unix()-5, now.Unix()-1)
	insertStatisticsRun(t, s, v, "succeeded", weekStart-100, weekStart-2, weekStart)
	insertStatisticsRun(t, s, v, "failed", weekStart-100, weekStart-3, weekStart-1)
	insertStatisticsRun(t, s, v, "failed", now.AddDate(0, 0, -10).Unix()-100, now.AddDate(0, 0, -10).Unix()-5, now.AddDate(0, 0, -10).Unix())
	insertStatisticsRun(t, s, v, "failed", now.Unix()+2, now.Unix()+2, now.Unix()+3)
	insertStatisticsRun(t, s, v, "failed", 0, 0, 0)
	queued := statisticsSchedule(t, s, now)
	running := statisticsSchedule(t, s, now)
	insertStatisticsRun(t, s, queued, "queued", now.Unix(), 0, 0)
	insertStatisticsRun(t, s, running, "running", now.Unix()-2, now.Unix()-1, 0)
	before := statisticsRunSnapshot(t, s)
	for _, c := range []struct {
		period                            string
		total, succeeded, failed, skipped int64
	}{{"7", 602, 362, 200, 40}, {"30", 604, 362, 202, 40}} {
		out, err := s.ScheduleRunStatistics(context.Background(), ScheduleStatisticsQuery{Period: c.period, Timezone: "UTC"}, now)
		if err != nil || out.Total != c.total || out.Succeeded != c.succeeded || out.Failed != c.failed || out.Skipped != c.skipped || out.TodayStarted != 562 || out.FailedLast7Days != 200 || out.Total != out.Succeeded+out.Failed+out.Skipped {
			t.Fatal(c, out, err)
		}
	}
	custom, err := s.ScheduleRunStatistics(context.Background(), ScheduleStatisticsQuery{Period: "custom", Timezone: "UTC", FromDate: "2026-10-24", ToDate: "2026-10-24"}, now)
	if err != nil || custom.Total != 601 || custom.TodayStarted != 562 || custom.FailedLast7Days != 200 || custom.ToExclusive != now.Unix()+1 {
		t.Fatal(custom, err)
	}
	recent, err := s.ScheduleRuns(100)
	if err != nil || len(recent) != 100 {
		t.Fatal("recent log bound changed", len(recent), err)
	}
	if !reflect.DeepEqual(before, statisticsRunSnapshot(t, s)) {
		t.Fatal("reading aggregate rewrote historical times or states")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.ScheduleRunStatistics(ctx, ScheduleStatisticsQuery{}, now); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled query continued", err)
	}
}

func TestScheduleStatisticsCalendarDSTMidnightAndSkippedDate(t *testing.T) {
	now := time.Date(2020, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		zone, date string
		hours      int
	}{{"America/New_York", "2020-03-08", 23}, {"America/New_York", "2020-11-01", 25}, {"America/Havana", "2020-03-08", 23}, {"America/Havana", "2020-11-01", 25}, {"Asia/Shanghai", "2020-11-01", 24}, {"Pacific/Apia", "2011-12-29", 24}} {
		t.Run(c.zone+"/"+c.date, func(t *testing.T) {
			_, from, to, _, err := scheduleStatisticsWindow(ScheduleStatisticsQuery{Period: "custom", Timezone: c.zone, FromDate: c.date, ToDate: c.date}, now)
			if err != nil || to.Sub(from) != time.Duration(c.hours)*time.Hour || from.In(from.Location()).Format("2006-01-02") != c.date {
				t.Fatal(from, to, err)
			}
		})
	}
	_, _, _, _, err := scheduleStatisticsWindow(ScheduleStatisticsQuery{Period: "custom", Timezone: "Pacific/Apia", FromDate: "2011-12-30", ToDate: "2011-12-30"}, now)
	if !errors.Is(err, errScheduleStatisticsRange) {
		t.Fatal("nonexistent calendar day accepted", err)
	}
	s := testStore(t)
	v := statisticsSchedule(t, s, now)
	for _, stamp := range []string{"2020-11-01T04:30:00Z", "2020-11-01T05:30:00Z"} {
		at, err := time.Parse(time.RFC3339, stamp)
		if err != nil {
			t.Fatal(err)
		}
		insertStatisticsRun(t, s, v, "succeeded", at.Unix()-1, at.Unix(), at.Unix()+1)
	}
	observation := time.Date(2020, 11, 1, 18, 0, 0, 0, time.UTC)
	out, err := s.ScheduleRunStatistics(context.Background(), ScheduleStatisticsQuery{Period: "custom", Timezone: "America/Havana", FromDate: "2020-11-01", ToDate: "2020-11-01"}, observation)
	if err != nil || out.Total != 2 || out.TodayStarted != 2 {
		t.Fatal("one repeated midnight was dropped", out, err)
	}
}

func TestScheduleStatisticsQueryBoundsAndAtomicMigration(t *testing.T) {
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	for _, q := range []ScheduleStatisticsQuery{
		{Period: "all"}, {Period: "7", FromDate: "2026-10-24"}, {Timezone: "not-a-zone"},
		{Period: "custom", FromDate: "2026-02-30", ToDate: "2026-03-01"},
		{Period: "custom", FromDate: "2026-10-24", ToDate: "2026-10-25"},
		{Period: "custom", FromDate: "2026-10-24", ToDate: "2026-10-23"},
		{Period: "custom", FromDate: "2025-10-23", ToDate: "2026-10-24"},
		{Period: "custom", FromDate: "1969-12-31", ToDate: "1970-01-01"},
		{Period: "custom", FromDate: "2026-1-01", ToDate: "2026-10-24"},
	} {
		if _, _, _, _, err := scheduleStatisticsWindow(q, now); !errors.Is(err, errScheduleStatisticsRange) {
			t.Fatal(q, err)
		}
	}
	if _, _, _, _, err := scheduleStatisticsWindow(ScheduleStatisticsQuery{Period: "custom", FromDate: "2025-10-24", ToDate: "2026-10-24"}, now); err != nil {
		t.Fatal("366 calendar days rejected", err)
	}
	s := testStore(t)
	v := statisticsSchedule(t, s, now)
	insertStatisticsRun(t, s, v, "succeeded", 1, 2, 3)
	before := statisticsRunSnapshot(t, s)
	for _, statement := range []string{`DELETE FROM schema_migrations WHERE version=61`, `DROP INDEX schedule_run_stats_completed`, `DROP INDEX schedule_run_stats_started`, `CREATE INDEX schedule_run_stats_completed ON schedule_runs(state)`} {
		if _, err := s.DB.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := MigrateScheduleStatistics(s.DB, Now()); err == nil {
		t.Fatal("foreign index was silently replaced")
	}
	var applied, started int
	s.DB.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=61`).Scan(&applied)
	s.DB.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name='schedule_run_stats_started'`).Scan(&started)
	if applied != 0 || started != 0 || !reflect.DeepEqual(before, statisticsRunSnapshot(t, s)) {
		t.Fatal("failed migration partially published or changed runs")
	}
	if _, err := s.DB.Exec(`DROP INDEX schedule_run_stats_completed`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := MigrateScheduleStatistics(s.DB, Now()); err != nil {
			t.Fatal(err)
		}
	}
	s.DB.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=61`).Scan(&applied)
	if applied != 1 || !reflect.DeepEqual(before, statisticsRunSnapshot(t, s)) {
		t.Fatal("migration replay touched history")
	}
}

func TestScheduleStatisticsHTTPAuthorizationValidationAndNoExecutor(t *testing.T) {
	s := testStore(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("statistics-test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, ID(), "admin", hash, Now()); err != nil {
		t.Fatal(err)
	}
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing"})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	if w := request("GET", "/api/schedules/statistics?period=7&timezone=UTC", "", nil); w.Code != 401 {
		t.Fatal("anonymous aggregate accepted", w.Code)
	}
	w := request("POST", "/api/login", `{"username":"admin","password":"statistics-test-password"}`, nil)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	cookie := w.Result().Cookies()[0]
	for _, query := range []string{"period=all", "period=7&period=30", "unknown=1", "period=custom&from=invalid&to=invalid", "timezone=not-a-zone"} {
		if w := request("GET", "/api/schedules/statistics?"+query, "", cookie); w.Code != 400 {
			t.Fatal(query, w.Code, w.Body.String())
		}
	}
	w = request("GET", "/api/schedules/statistics?period=7&timezone=Asia%2FShanghai", "", cookie)
	var out ScheduleStatistics
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Timezone != "Asia/Shanghai" || out.Total != 0 || out.AsOf <= 0 {
		t.Fatal(w.Code, w.Body.String())
	}
}
