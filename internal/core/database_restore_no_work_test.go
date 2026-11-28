package core

import (
	"encoding/json"
	"reflect"
	"testing"
)

func noWorkResultFixture(op DatabaseOperation) DatabaseResult {
	return DatabaseResult{State: "failed", DatabaseStatus: "ready", Error: "original dispatch never entered restore", RestoreNoWork: &DatabaseRestoreNoWork{Format: 1, JobID: op.JobID, Basis: DatabaseRestoreNoWorkBasis, OperationSHA256: DatabaseRestoreOperationSHA256(op), DatabaseSHA256: DatabaseRestoreOriginalSHA256(op), ReceiptBinding: Hash("original fenced absence proof"), Revision: op.PreviousDatabase.Revision}}
}

func TestDatabaseRestoreNoWorkAtomicClosureAndNoDuplicateWrites(t *testing.T) {
	for _, phase := range []string{"queued", "failed-attention"} {
		t.Run(phase, func(t *testing.T) {
			s, op := cleanupStoreFixture(t)
			if phase == "failed-attention" {
				if e := s.FinishDatabase(op, DatabaseResult{State: "failed", DatabaseStatus: "needs_attention", Error: "original process interrupted"}); e != nil {
					t.Fatal(e)
				}
			}
			result := noWorkResultFixture(op)
			if e := s.FinishDatabase(op, result); e != nil {
				t.Fatal(e)
			}
			d, e := s.Database(op.Database.ID)
			if e != nil || d.Status != "ready" || d.Revision != op.PreviousDatabase.Revision || d.LastJobID != op.PreviousDatabase.LastJobID {
				t.Fatal("no-work changed data revision", d, e)
			}
			var receipt string
			if e = s.DB.QueryRow("SELECT receipt FROM mysql_restore_no_work WHERE job_id=?", op.JobID).Scan(&receipt); e != nil {
				t.Fatal(e)
			}
			var got DatabaseRestoreNoWork
			_ = json.Unmarshal([]byte(receipt), &got)
			if got != *result.RestoreNoWork {
				t.Fatal("original receipt changed")
			}
			if _, e = s.DB.Exec(`CREATE TRIGGER no_no_work_rewrite BEFORE UPDATE ON mysql_restore_no_work BEGIN SELECT RAISE(ABORT,'receipt refreshed');END;CREATE TRIGGER no_old_job_rewrite BEFORE UPDATE ON mysql_jobs BEGIN SELECT RAISE(ABORT,'old result rewritten');END;CREATE TRIGGER no_late_db_rewrite BEFORE UPDATE ON mysql_databases BEGIN SELECT RAISE(ABORT,'late DB rewritten');END;CREATE TRIGGER no_duplicate_audit BEFORE INSERT ON audit_logs BEGIN SELECT RAISE(ABORT,'duplicate audit');END`); e != nil {
				t.Fatal(e)
			}
			if e = s.FinishDatabase(op, result); e != nil {
				t.Fatal("same proof not observation only", e)
			}
		})
	}
}
func TestDatabaseRestoreNoWorkRejectsMixedOrForeignProof(t *testing.T) {
	for _, kind := range []string{"legacy", "job", "operation", "database", "revision", "receipt", "cleanup", "backup", "success", "not-ready", "table-failure"} {
		t.Run(kind, func(t *testing.T) {
			s, op := cleanupStoreFixture(t)
			r := noWorkResultFixture(op)
			switch kind {
			case "legacy":
				c := *op.Restore
				c.Format = 1
				c.DisconnectInstanceClients = false
				c.LockInstanceAccounts = false
				op.Restore = &c
			case "job":
				r.RestoreNoWork.JobID = ID()
			case "operation":
				r.RestoreNoWork.OperationSHA256 = Hash("other")
			case "database":
				r.RestoreNoWork.DatabaseSHA256 = Hash("other")
			case "revision":
				r.RestoreNoWork.Revision++
			case "receipt":
				r.RestoreNoWork.ReceiptBinding = ""
			case "cleanup":
				r.RestoreCleanup = &DatabaseRestoreCleanup{}
			case "backup":
				r.Backup = op.Backup
			case "success":
				r.State = "succeeded"
			case "not-ready":
				r.DatabaseStatus = "needs_attention"
			case "table-failure":
				_, _ = s.DB.Exec(`CREATE TRIGGER fail_no_work BEFORE INSERT ON mysql_restore_no_work BEGIN SELECT RAISE(ABORT,'explicit atomic failure');END`)
			}
			if e := s.FinishDatabase(op, r); e == nil {
				t.Fatal("bad no-work accepted", kind)
			}
			d, _ := s.Database(op.Database.ID)
			var state string
			var count int
			s.DB.QueryRow("SELECT state FROM mysql_jobs WHERE id=?", op.JobID).Scan(&state)
			s.DB.QueryRow("SELECT count(*) FROM mysql_restore_no_work").Scan(&count)
			if d.Status != "updating" || state != "queued" || count != 0 {
				t.Fatal("refusal/transaction failure changed original state", d, state, count)
			}
		})
	}
}
func TestDatabaseRestoreNoWorkLateOriginalCannotChangeNewOperation(t *testing.T) {
	s, op := cleanupStoreFixture(t)
	r := noWorkResultFixture(op)
	if e := s.FinishDatabase(op, r); e != nil {
		t.Fatal(e)
	}
	if _, e := s.DB.Exec(`INSERT INTO mysql_database_lifecycle(database_id,revision,last_job_id) VALUES(?,5,?) ON CONFLICT(database_id) DO UPDATE SET revision=5,last_job_id=excluded.last_job_id`, op.Database.ID, ID()); e != nil {
		t.Fatal(e)
	}
	before, _ := s.Database(op.Database.ID)
	if before.Revision != 5 {
		t.Fatal("later revision fixture did not advance")
	}
	if e := s.FinishDatabase(op, r); e != nil {
		t.Fatal(e)
	}
	after, _ := s.Database(op.Database.ID)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("late no-work changed newer DB")
	}
	r.RestoreNoWork.ReceiptBinding = Hash("replacement")
	if e := s.FinishDatabase(op, r); e == nil {
		t.Fatal("original receipt replaced")
	}
}
func TestDatabaseRestoreNoWorkMigrationIsAdditiveAndStrict(t *testing.T) {
	for _, kind := range []string{"changed-table", "marker-failure"} {
		t.Run(kind, func(t *testing.T) {
			s := testStore(t)
			if kind == "changed-table" {
				_, _ = s.DB.Exec("ALTER TABLE mysql_restore_no_work ADD COLUMN foreign_decision TEXT")
			} else {
				_, _ = s.DB.Exec(`DELETE FROM schema_migrations WHERE version=65;DROP TABLE mysql_restore_no_work;CREATE TRIGGER no_marker65 BEFORE INSERT ON schema_migrations WHEN NEW.version=65 BEGIN SELECT RAISE(ABORT,'marker failed');END`)
			}
			if e := MigrateDatabaseRestoreNoWork(s.DB, Now()); e == nil {
				t.Fatal("foreign/failed migration accepted")
			}
			if kind == "marker-failure" {
				var tables, markers int
				s.DB.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='mysql_restore_no_work'").Scan(&tables)
				s.DB.QueryRow("SELECT count(*) FROM schema_migrations WHERE version=65").Scan(&markers)
				if tables != 0 || markers != 0 {
					t.Fatal("migration not rolled back", tables, markers)
				}
			}
		})
	}
}

func TestDatabaseRestoreNoWorkCannotBecomeDifferentCleanupDecision(t *testing.T) {
	s, op := cleanupStoreFixture(t)
	r := noWorkResultFixture(op)
	if e := s.FinishDatabase(op, r); e != nil {
		t.Fatal(e)
	}
	if _, e := s.DB.Exec("UPDATE mysql_databases SET status='needs_attention' WHERE id=?", op.Database.ID); e != nil {
		t.Fatal(e)
	}
	if e := s.FinishDatabase(op, cleanupResultFixture(op, "original_preserved", "completed")); e == nil {
		t.Fatal("late cleanup replaced original no-work proof")
	}
	var count int
	s.DB.QueryRow("SELECT count(*) FROM mysql_restore_cleanup WHERE job_id=?", op.JobID).Scan(&count)
	if count != 0 {
		t.Fatal("contradictory receipt committed")
	}
	d, _ := s.Database(op.Database.ID)
	if d.Status != "needs_attention" {
		t.Fatal("late original changed later status")
	}
}
