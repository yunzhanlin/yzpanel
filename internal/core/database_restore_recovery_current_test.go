package core

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestDatabaseRestoreRecoveryHTTPDeliveredCleanupPreservesWorkerSnapshot(t *testing.T) {
	f := restoreRecoveryHTTPTest(t)
	r, e := f.s.ReserveDatabaseRestoreRecovery(f.op.JobID, f.req, f.root, "admin")
	if e != nil {
		t.Fatal(e)
	}
	closed, result := controlCompletionFixture(f.op, f.req, "original_preserved")
	r, e = f.s.CompleteDatabaseRestoreRecovery(r, closed, result)
	if e != nil {
		t.Fatal(e)
	}
	f.root = closed
	before := monthlySQLRows(t, f.s.DB, "SELECT rowid,* FROM mysql_restore_recovery_requests ORDER BY rowid")
	jobs := monthlySQLRows(t, f.s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid")
	for i := 0; i < 2; i++ {
		w := f.request("GET", f.path(), nil, "", false)
		var view databaseRestoreRecoveryView
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || view.Current == nil || view.Current.Recovery.CleanupState != "completed" || view.CanStart || view.CanResume {
			t.Fatal("delivered cleanup still displayed as unavailable", w.Code, w.Body.String())
		}
		if len(view.Controls) != 1 || !reflect.DeepEqual(view.Controls[0], r) || view.Controls[0].Completion.Status.Recovery.CleanupState != "pending" || view.Controls[0].OriginalError != "first original failure" {
			t.Fatal("current display rewrote original worker/control history", view)
		}
	}
	if f.root != closed || f.root.Recovery.CleanupState != "pending" || f.writes != 0 || before != monthlySQLRows(t, f.s.DB, "SELECT rowid,* FROM mysql_restore_recovery_requests ORDER BY rowid") || jobs != monthlySQLRows(t, f.s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid") {
		t.Fatal("readonly display changed Root snapshot, SQL task or durable control")
	}
}

func TestDatabaseRestoreRecoveryCleanupDisplayRejectsUnboundDelivery(t *testing.T) {
	s, op, req, root := recoveryControlFixture(t)
	r, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin")
	if e != nil {
		t.Fatal(e)
	}
	closed, result := controlCompletionFixture(op, req, "original_preserved")
	r, e = s.CompleteDatabaseRestoreRecovery(r, closed, result)
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"no-control", "pending-control", "pending-cleanup", "bare-result", "changed-binding", "another-worker", "changed-operation", "changed-original-error", "active-worker"} {
		t.Run(kind, func(t *testing.T) {
			var copy DatabaseRestoreRecoveryControl
			raw, _ := json.Marshal(r)
			if e := json.Unmarshal(raw, &copy); e != nil {
				t.Fatal(e)
			}
			current := closed
			all := []DatabaseRestoreRecoveryControl{copy}
			switch kind {
			case "no-control":
				all = nil
			case "pending-control":
				all[0].State, all[0].Completion = "pending", nil
			case "pending-cleanup":
				all[0].Completion.Result = cleanupResultFixture(op, "original_preserved", "pending")
			case "bare-result":
				all[0].Completion.Result = DatabaseResult{State: "failed", DatabaseStatus: "ready"}
			case "changed-binding":
				all[0].Completion.Result.RestoreCleanup.JobID = ID()
			case "another-worker":
				current.WorkerID, current.LatestWorkerID = ID(), ID()
			case "changed-operation":
				current.OperationSHA = Hash("another original operation")
			case "changed-original-error":
				current.Recovery.OriginalError = "different original error"
			case "active-worker":
				current.State, current.Quiescent = "running", false
			}
			got := projectDatabaseRestoreRecoveryDeliveredCleanup(op, current, all)
			if got != current || r.Completion.Status != closed || r.Completion.Result.RestoreCleanup.State != "completed" {
				t.Fatal("unproved or different work promoted cleanup completion", got)
			}
		})
	}
}
