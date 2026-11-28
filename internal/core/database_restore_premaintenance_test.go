package core

import (
	"encoding/json"
	"testing"
)

func preMaintenanceResultFixture(op DatabaseOperation, state string) DatabaseResult {
	r := cleanupResultFixture(op, "original_preserved", state)
	r.Backup = DatabaseBackup{}
	r.RestoreCleanup.Format = 2
	r.RestoreCleanup.MaintenanceBinding = ""
	r.RestoreCleanup.MaintenanceState = "not_started"
	r.RestoreCleanup.PreparationBinding = Hash("original fenced pre-maintenance proof")
	return r
}

func TestDatabaseRestorePreMaintenanceAtomicPendingAndClosure(t *testing.T) {
	s, op := cleanupStoreFixture(t)
	pending := preMaintenanceResultFixture(op, "pending")
	if e := s.FinishDatabase(op, pending); e != nil {
		t.Fatal(e)
	}
	d, e := s.Database(op.Database.ID)
	if e != nil || d.Status != DatabaseRestoreCleanupPending || d.Revision != op.PreviousDatabase.Revision {
		t.Fatal(e, d)
	}
	var receipt, at string
	if e = s.DB.QueryRow("SELECT receipt,updated_at FROM mysql_restore_cleanup WHERE job_id=?", op.JobID).Scan(&receipt, &at); e != nil {
		t.Fatal(e)
	}
	if e = s.FinishDatabase(op, pending); e != nil {
		t.Fatal(e)
	}
	var same, at2 string
	_ = s.DB.QueryRow("SELECT receipt,updated_at FROM mysql_restore_cleanup WHERE job_id=?", op.JobID).Scan(&same, &at2)
	if same != receipt || at2 != at {
		t.Fatal("same pending receipt refreshed")
	}
	changed := pending
	c := *pending.RestoreCleanup
	changed.RestoreCleanup = &c
	c.PreparationBinding = Hash("different original")
	if e = s.FinishDatabase(op, changed); e == nil {
		t.Fatal("original proof replaced")
	}
	final := preMaintenanceResultFixture(op, "completed")
	if e = s.FinishDatabase(op, final); e != nil {
		t.Fatal(e)
	}
	d, e = s.Database(op.Database.ID)
	if e != nil || d.Status != "ready" || d.Revision != op.PreviousDatabase.Revision {
		t.Fatal(e, d)
	}
	var count int
	_ = s.DB.QueryRow("SELECT count(*) FROM mysql_restore_no_work WHERE job_id=?", op.JobID).Scan(&count)
	if count != 0 {
		t.Fatal("partial admin misclassified no-work")
	}
	var raw string
	_ = s.DB.QueryRow("SELECT receipt FROM mysql_restore_cleanup WHERE job_id=?", op.JobID).Scan(&raw)
	var got DatabaseRestoreCleanup
	if json.Unmarshal([]byte(raw), &got) != nil || got.Format != 2 || got.MaintenanceBinding != "" || got.State != "completed" {
		t.Fatal(raw)
	}
}

func TestDatabaseRestorePreMaintenanceRejectsInventedGuardOrData(t *testing.T) {
	for _, kind := range []string{"fake-guard", "missing-proof", "missing-state", "legacy-with-proof", "committed", "restored", "before-backup", "partial-backup", "wrong-revision", "success"} {
		t.Run(kind, func(t *testing.T) {
			s, op := cleanupStoreFixture(t)
			r := preMaintenanceResultFixture(op, "pending")
			switch kind {
			case "fake-guard":
				r.RestoreCleanup.MaintenanceBinding = Hash("empty guard is not a real guard")
			case "missing-proof":
				r.RestoreCleanup.PreparationBinding = ""
			case "missing-state":
				r.RestoreCleanup.MaintenanceState = ""
			case "legacy-with-proof":
				r.RestoreCleanup.Format = 1
				r.RestoreCleanup.MaintenanceBinding = Hash("legacy guard")
			case "committed":
				r.RestoreCleanup.Outcome = "committed"
				r.RestoreCleanup.Revision = op.Database.Revision
			case "restored":
				r.RestoreCleanup.Outcome = "original_restored"
			case "before-backup":
				r.Backup = op.Backup
			case "partial-backup":
				r.Backup.SHA256 = Hash("partial")
			case "wrong-revision":
				r.RestoreCleanup.Revision++
			case "success":
				r.State = "succeeded"
				r.DatabaseStatus = "ready"
			}
			if e := s.FinishDatabase(op, r); e == nil {
				t.Fatal("unsafe pre-maintenance closure accepted")
			}
			var count int
			_ = s.DB.QueryRow("SELECT count(*) FROM mysql_restore_cleanup WHERE job_id=?", op.JobID).Scan(&count)
			if count != 0 {
				t.Fatal("invalid receipt partially committed")
			}
		})
	}
}
