package core

import (
	"database/sql"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Explicitly opted in only on our owned Debian12 QA guest. Open read-only and
// never run migrations, NewServer, reconciliation or an executor operation.
func TestDatabaseRestoreRecoveryRecordedActualLedgerReadOnly(t *testing.T) {
	if os.Getenv("PANEL_M455_VERIFY_ORIGINAL_LEDGER") != "1" {
		t.Skip("owned original ledger inspection is explicit")
	}
	db, e := sql.Open("sqlite", "file:/var/lib/panel/panel.db?mode=ro")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	s := &Store{DB: db}
	beforeJobs := monthlySQLRows(t, db, "SELECT rowid,* FROM mysql_jobs WHERE id IN ('cb67d4acf00330e554b4f57c8da30d22','0d6e43fa7bb4627cc940a5279408a7e6') ORDER BY rowid")
	beforeControls := monthlySQLRows(t, db, "SELECT rowid,* FROM mysql_restore_recovery_requests ORDER BY rowid")
	// These original fault tasks have already received their typed data closure.
	// Reading their stored delivery does not re-inspect or dispatch a worker.
	for _, id := range []string{"cb67d4acf00330e554b4f57c8da30d22", "0d6e43fa7bb4627cc940a5279408a7e6"} {
		t.Run(id, func(t *testing.T) {
			op, _, _, err := databaseRestoreRecoveryOperation(db, id)
			if err != nil {
				t.Fatal(err)
			}
			all, err := s.databaseRestoreRecoveryControls(id)
			if err != nil {
				t.Fatal(err)
			}
			got := recordedDatabaseRestoreRecoveryResult(op, all)
			if len(all) == 0 {
				if got != nil {
					t.Fatal("invented original control")
				}
				return
			}
			if got == nil || got.JobID != id || got.OperationSHA != DatabaseRestoreOperationSHA256(op) || got.RequestID != all[len(all)-1].ID || got.Outcome != "original_preserved" || got.CleanupState != "completed" || got.Revision != op.PreviousDatabase.Revision {
				t.Fatalf("original completion not projected: %+v", got)
			}
			raw, _ := json.Marshal(got)
			for _, field := range []string{"worker_quiescent", "worker_id", "can_resume", "can_start", "current"} {
				if strings.Contains(string(raw), `"`+field+`"`) {
					t.Fatal("historical result fabricated current work authority", field)
				}
			}
			t.Logf("original completed controls=%d request=%s data=%s revision=%d; current worker authority excluded", len(all), got.RequestID, got.Outcome, got.Revision)
		})
	}
	if beforeJobs != monthlySQLRows(t, db, "SELECT rowid,* FROM mysql_jobs WHERE id IN ('cb67d4acf00330e554b4f57c8da30d22','0d6e43fa7bb4627cc940a5279408a7e6') ORDER BY rowid") || beforeControls != monthlySQLRows(t, db, "SELECT rowid,* FROM mysql_restore_recovery_requests ORDER BY rowid") {
		t.Fatal("read-only historical projection changed original SQL ledger")
	}
}
