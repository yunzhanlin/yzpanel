package core

import (
	"strings"
	"testing"
	"time"
)

// Construct an explicit prior schema from a disposable Store only. This is not
// a copy of an installed database and never updates the candidate's history.
func scheduleContextLegacyFixture(t *testing.T) (*Store, ScheduleRun) {
	t.Helper()
	s := testStore(t)
	v := intentScriptPlan(t, s, time.Now())
	run, e := s.QueueScheduleRun(v.ID, "manual", "admin", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(`DROP TABLE schedule_run_contexts; ALTER TABLE schedule_runs DROP COLUMN context_format; DELETE FROM schema_migrations WHERE version=67`); e != nil {
		t.Fatal(e)
	}
	run.ContextFormat = 0
	return s, run
}
func TestScheduleContextMigrationKeepsLegacyHistoryAndRows(t *testing.T) {
	s, run := scheduleContextLegacyFixture(t)
	if _, e := s.DB.Exec(`UPDATE schedule_runs SET state='succeeded' WHERE id=?`, run.ID); e != nil {
		t.Fatal(e)
	}
	cols := "rowid,id,schedule_id,schedule_name,trigger,state,scheduled_for,started_at,finished_at,job_id,artifact_id,error,log,created_at"
	before := monthlySQLRows(t, s.DB, `SELECT `+cols+` FROM schedule_runs ORDER BY rowid`)
	at := "2026-11-27T06:00:00Z"
	if e := MigrateScheduleRunContexts(s.DB, at); e != nil {
		t.Fatal(e)
	}
	if monthlySQLRows(t, s.DB, `SELECT `+cols+` FROM schedule_runs ORDER BY rowid`) != before {
		t.Fatal("migration rewrote original runs")
	}
	got, e := s.ScheduleRun(run.ID)
	if e != nil || got.ContextFormat != 0 {
		t.Fatal(got, e)
	}
	var n int
	if e := s.DB.QueryRow(`SELECT count(*) FROM schedule_run_contexts`).Scan(&n); e != nil {
		t.Fatal(e)
	}
	if n != 0 {
		t.Fatal("legacy context inferred")
	}
	if _, e = readScheduleRunContext(s.DB, got); e == nil {
		t.Fatal("legacy history adopted current plan")
	}
	first := monthlySQLRows(t, s.DB, `SELECT * FROM schema_migrations ORDER BY version`)
	if e = MigrateScheduleRunContexts(s.DB, "2026-11-28T06:00:00Z"); e != nil {
		t.Fatal(e)
	}
	if first != monthlySQLRows(t, s.DB, `SELECT * FROM schema_migrations ORDER BY version`) {
		t.Fatal("reopen refreshed migration history")
	}
	if _, e = s.DB.Exec(`INSERT INTO schedule_run_contexts(run_id,format,schedule_id,kind,target_id,revision,actor,request_key,payload,payload_sha256) VALUES(?,1,?,'admin_script',?,1,'admin',NULL,'{}','bad')`, run.ID, run.ScheduleID, strings.Repeat("0", 32)); e != nil {
		t.Fatal(e)
	}
	if _, e = readScheduleRunContext(s.DB, got); e == nil {
		t.Fatal("legacy record silently accepted inferred context")
	}
}
func TestScheduleContextMigrationRefusesUnknownOrPartialSchema(t *testing.T) {
	for _, mode := range []string{"extra-column", "partial-table", "missing-prior", "bad-time"} {
		t.Run(mode, func(t *testing.T) {
			s, run := scheduleContextLegacyFixture(t)
			if _, e := s.DB.Exec(`UPDATE schedule_runs SET state='failed' WHERE id=?`, run.ID); e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "extra-column":
				if _, e := s.DB.Exec(`ALTER TABLE schedule_runs ADD COLUMN unknown INTEGER`); e != nil {
					t.Fatal(e)
				}
			case "partial-table":
				if _, e := s.DB.Exec(`CREATE TABLE schedule_run_contexts(sentinel TEXT);INSERT INTO schedule_run_contexts VALUES('original')`); e != nil {
					t.Fatal(e)
				}
			case "missing-prior":
				if _, e := s.DB.Exec(`DELETE FROM schema_migrations WHERE version=66`); e != nil {
					t.Fatal(e)
				}
			}
			before := monthlySQLRows(t, s.DB, `SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name`)
			rows := monthlySQLRows(t, s.DB, `SELECT rowid,* FROM schedule_runs`)
			history := monthlySQLRows(t, s.DB, `SELECT * FROM schema_migrations ORDER BY version`)
			at := "2026-11-27T06:00:00Z"
			if mode == "bad-time" {
				at = "not-time"
			}
			if e := MigrateScheduleRunContexts(s.DB, at); e == nil {
				t.Fatal("unknown schema accepted")
			}
			if before != monthlySQLRows(t, s.DB, `SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name`) || rows != monthlySQLRows(t, s.DB, `SELECT rowid,* FROM schedule_runs`) || history != monthlySQLRows(t, s.DB, `SELECT * FROM schema_migrations ORDER BY version`) {
				t.Fatal("failed migration changed schema or history")
			}
		})
	}
}
