package core

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestScheduleContextMigrationRefusesActiveLegacyWithoutMutation(t *testing.T) {
	for _, state := range []string{"queued", "running"} {
		t.Run(state, func(t *testing.T) {
			s, run := scheduleContextLegacyFixture(t)
			if _, e := s.DB.Exec(`UPDATE schedule_runs SET state=? WHERE id=?`, state, run.ID); e != nil {
				t.Fatal(e)
			}
			schema := monthlySQLRows(t, s.DB, `SELECT type,name,sql FROM sqlite_master ORDER BY type,name`)
			rows := monthlySQLRows(t, s.DB, `SELECT rowid,* FROM schedule_runs`)
			history := monthlySQLRows(t, s.DB, `SELECT * FROM schema_migrations ORDER BY version`)
			if e := MigrateScheduleRunContexts(s.DB, Now()); e == nil {
				t.Fatal("active legacy crossed migration without original intent")
			}
			if schema != monthlySQLRows(t, s.DB, `SELECT type,name,sql FROM sqlite_master ORDER BY type,name`) || rows != monthlySQLRows(t, s.DB, `SELECT rowid,* FROM schedule_runs`) || history != monthlySQLRows(t, s.DB, `SELECT * FROM schema_migrations ORDER BY version`) {
				t.Fatal("refusal rewrote original work or schema")
			}
		})
	}
}
func TestLegacyScheduleRuntimeKeepsUnknownOriginalWork(t *testing.T) {
	for _, mode := range []string{"queued", "queued-with-original-lower-job", "running-script"} {
		t.Run(mode, func(t *testing.T) {
			s := testStore(t)
			now := time.Now()
			v := intentScriptPlan(t, s, now)
			run, e := s.QueueScheduleRun(v.ID, "manual", "admin", now)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "running-script" {
				if e = s.startQueuedScheduleRun(now); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "queued-with-original-lower-job" {
				server, db := scheduleDatabaseFixture(t, s)
				if _, e = s.QueueDatabase(DatabaseOperation{Action: "backup_database", Server: server, Database: db}, "schedule:"+run.ID, "schedule:"+v.ID); e != nil {
					t.Fatal(e)
				}
			}
			if _, e = s.DB.Exec(`DELETE FROM schedule_run_contexts WHERE run_id=?;UPDATE schedule_runs SET context_format=0 WHERE id=?`, run.ID, run.ID); e != nil {
				t.Fatal(e)
			}
			v.Script = "echo later-configuration\n"
			v.TimeoutSeconds = 29
			if _, e = s.UpdateSchedule(v.ID, v, "admin", now); e != nil {
				t.Fatal(e)
			}
			run, e = s.ScheduleRun(run.ID)
			if e != nil {
				t.Fatal(e)
			}
			before := scheduleIntentRows(t, s)
			if _, e = readScheduleRunContext(s.DB, run); e == nil {
				t.Fatal("legacy original guessed from current plan")
			}
			calls := 0
			ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"state":"completed","output":"unwanted"}`))}, nil
			})}}
			operations := []func() error{
				func() error { return s.startQueuedScheduleRun(now) }, func() error { return s.reconcileScheduleRuns(now) },
				func() error { return s.executeSiteScheduleRun(context.Background(), ex, now) }, func() error { return s.executeMariaDBScheduleRun(context.Background(), ex, now) },
				func() error { return s.executeLogCleanupScheduleRun(context.Background(), ex, now) }, func() error { return s.executeAdminScriptScheduleRun(context.Background(), ex, now) },
			}
			for i, op := range operations {
				if e = op(); e == nil || errors.Is(e, sql.ErrNoRows) {
					t.Fatalf("legacy boundary %d was treated as normal/absent: %v", i, e)
				}
				if calls != 0 || scheduleIntentRows(t, s) != before {
					t.Fatal("unknown original changed or dispatched", i, calls)
				}
			}
			schema := monthlySQLRows(t, s.DB, `SELECT type,name,sql FROM sqlite_master ORDER BY type,name`)
			if e = MigrateScheduleRunContexts(s.DB, Now()); e == nil {
				t.Fatal("existing schema accepted active legacy")
			}
			if scheduleIntentRows(t, s) != before || schema != monthlySQLRows(t, s.DB, `SELECT type,name,sql FROM sqlite_master ORDER BY type,name`) {
				t.Fatal("reopen changed original work")
			}
		})
	}
}
func TestLegacyScheduleTerminalHistoryNeverSelectsLaterRemote(t *testing.T) {
	for _, state := range []string{"succeeded", "failed", "skipped"} {
		t.Run(state, func(t *testing.T) {
			s, run := scheduleContextLegacyFixture(t)
			if _, e := s.DB.Exec(`UPDATE schedule_runs SET state=?,finished_at=123456 WHERE id=?`, state, run.ID); e != nil {
				t.Fatal(e)
			}
			if e := MigrateScheduleRunContexts(s.DB, Now()); e != nil {
				t.Fatal(e)
			}
			before := scheduleIntentRows(t, s)
			got, e := s.ScheduleRun(run.ID)
			if e != nil || got.State != state || got.FinishedAt != 123456 || got.ContextFormat != 0 {
				t.Fatal("original history unreadable", got, e)
			}
			if e = s.queueScheduleRunRemote(run.ID, "site", ID()); e == nil {
				t.Fatal("legacy remote selection still allowed")
			}
			if before != scheduleIntentRows(t, s) {
				t.Fatal("terminal read or remote request changed history")
			}
		})
	}
}
func TestScheduleContextReopenAllowsExactNewActiveRuns(t *testing.T) {
	s := testStore(t)
	now := time.Now()
	v := intentScriptPlan(t, s, now)
	run, e := s.QueueManualScheduleRun(v.ID, ID(), v.Revision, "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	for _, state := range []string{"queued", "running"} {
		if _, e = s.DB.Exec(`UPDATE schedule_runs SET state=? WHERE id=?`, state, run.ID); e != nil {
			t.Fatal(e)
		}
		before := scheduleIntentRows(t, s)
		history := monthlySQLRows(t, s.DB, `SELECT * FROM schema_migrations ORDER BY version`)
		if e = MigrateScheduleRunContexts(s.DB, Now()); e != nil {
			t.Fatal("new active original cannot reopen", state, e)
		}
		if scheduleIntentRows(t, s) != before || history != monthlySQLRows(t, s.DB, `SELECT * FROM schema_migrations ORDER BY version`) {
			t.Fatal("reopen rewrote new original")
		}
	}
}
