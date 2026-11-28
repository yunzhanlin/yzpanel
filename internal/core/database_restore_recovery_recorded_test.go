package core

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
)

func completedRecordedControlFixture(t *testing.T, kind string) (*Store, DatabaseOperation, DatabaseRestoreRecoveryControl) {
	t.Helper()
	s, op, req, root := recoveryControlFixture(t)
	r, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin")
	if e != nil {
		t.Fatal(e)
	}
	status, result := controlCompletionFixture(op, req, kind)
	r, e = s.CompleteDatabaseRestoreRecovery(r, status, result)
	if e != nil {
		t.Fatal(e)
	}
	return s, op, r
}

func TestDatabaseRestoreRecoveryRecordedDeliveryDoesNotBecomeCurrentWork(t *testing.T) {
	for _, kind := range []string{"committed", "original_restored", "original_preserved", "no-work"} {
		t.Run(kind, func(t *testing.T) {
			s, op, r := completedRecordedControlFixture(t, kind)
			before := monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_restore_recovery_requests ORDER BY rowid")
			raw, _ := json.Marshal(r)
			got := recordedDatabaseRestoreRecoveryResult(op, []DatabaseRestoreRecoveryControl{r})
			if got == nil || got.Basis != "completed_control" || got.RequestID != r.ID || got.JobID != op.JobID || got.OperationSHA != DatabaseRestoreOperationSHA256(op) || got.RecordedAt != r.UpdatedAt {
				t.Fatal("missing original immutable delivery", got)
			}
			want := "completed"
			outcome := kind
			if kind == "no-work" {
				want = "not_required"
				outcome = "original_preserved"
			}
			if got.CleanupState != want || got.Outcome != outcome {
				t.Fatal(got)
			}
			encoded, _ := json.Marshal(got)
			var fields map[string]any
			_ = json.Unmarshal(encoded, &fields)
			for _, name := range []string{"worker_quiescent", "worker_id", "worker_state", "state", "current"} {
				if _, ok := fields[name]; ok {
					t.Fatal("historical data invented a current worker", name)
				}
			}
			again := recordedDatabaseRestoreRecoveryResult(op, []DatabaseRestoreRecoveryControl{r})
			after, _ := json.Marshal(r)
			if !reflect.DeepEqual(got, again) || string(raw) != string(after) || before != monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_restore_recovery_requests ORDER BY rowid") {
				t.Fatal("reading refreshed old history")
			}
		})
	}
}

func TestDatabaseRestoreRecoveryRecordedDeliveryRejectsIncompleteOrMixedProof(t *testing.T) {
	for _, kind := range []string{"empty", "pending", "interrupted", "missing-completion", "bare-ready", "pending-cleanup", "foreign-operation", "other-request-id", "unknown-basis", "wrong-revision", "bad-date", "duplicate", "outstanding-later", "conflicting-earlier"} {
		t.Run(kind, func(t *testing.T) {
			_, op, r := completedRecordedControlFixture(t, "original_preserved")
			all := []DatabaseRestoreRecoveryControl{r}
			switch kind {
			case "empty":
				all = nil
			case "pending":
				all[0].State = "pending"
			case "interrupted":
				all[0].State = "interrupted"
			case "missing-completion":
				all[0].Completion = nil
			case "bare-ready":
				all[0].Completion.Result.RestoreCleanup = nil
			case "pending-cleanup":
				all[0].Completion.Result = cleanupResultFixture(op, "original_preserved", "pending")
			case "foreign-operation":
				op.JobID = ID()
			case "other-request-id":
				all[0].ID = ID()
			case "unknown-basis":
				all[0].Completion.Basis = "outer_success"
			case "wrong-revision":
				all[0].Completion.Result.RestoreCleanup.Revision++
			case "bad-date":
				all[0].UpdatedAt = "not-a-date"
			case "duplicate":
				all = append(all, r)
			case "outstanding-later":
				next := r
				next.ID = ID()
				next.Request.ID = next.ID
				next.State = "pending"
				next.Completion = nil
				all = append(all, next)
			case "conflicting-earlier":
				var prior DatabaseRestoreRecoveryControl
				b, _ := json.Marshal(r)
				_ = json.Unmarshal(b, &prior)
				prior.ID = ID()
				prior.Request.ID = prior.ID
				prior.Completion.Result.RestoreCleanup.ReceiptBinding = Hash("another complete receipt")
				all = []DatabaseRestoreRecoveryControl{prior, r}
			}
			if recordedDatabaseRestoreRecoveryResult(op, all) != nil {
				t.Fatal("unproven historical delivery displayed", kind)
			}
		})
	}
}

func TestDatabaseRestoreRecoveryHTTPRecordedDataWhileRootUnknownIsReadOnly(t *testing.T) {
	f := restoreRecoveryHTTPTest(t)
	r, e := f.s.ReserveDatabaseRestoreRecovery(f.op.JobID, f.req, f.root, "admin")
	if e != nil {
		t.Fatal(e)
	}
	closed, result := controlCompletionFixture(f.op, f.req, "original_preserved")
	closed.State, closed.WorkerState = "interrupted", "running"
	r, e = f.s.CompleteDatabaseRestoreRecovery(r, closed, result)
	if e != nil {
		t.Fatal(e)
	}
	f.rootUnavailable = true
	before := monthlySQLRows(t, f.s.DB, "SELECT rowid,* FROM mysql_restore_recovery_requests ORDER BY rowid")
	jobs := monthlySQLRows(t, f.s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid")
	for i := 0; i < 2; i++ {
		w := f.request("GET", f.path(), nil, "", true)
		var view databaseRestoreRecoveryView
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &view) != nil || view.Current != nil || view.StatusError == "" || view.RecordedResult == nil || view.RecordedResult.RequestID != r.ID || view.RecordedResult.Outcome != "original_preserved" || view.RecordedResult.CleanupState != "completed" || view.CanStart || view.CanResume {
			t.Fatal("unknown Root was invented as quiescent, or original data lost", w.Code, w.Body.String())
		}
	}
	// This display field must not become a fresh resume authorization. A new
	// request still needs the normal current Root/runtime/proof protocol.
	payload := f.input()
	payload["request_id"], payload["after_worker"] = ID(), closed.WorkerID
	key := payload["request_id"].(string)
	w := f.request("POST", f.path(), payload, key, true)
	if w.Code != http.StatusServiceUnavailable || f.writes != 0 {
		t.Fatal("display authorized recovery while Root unavailable", w.Code, w.Body.String())
	}
	if before != monthlySQLRows(t, f.s.DB, "SELECT rowid,* FROM mysql_restore_recovery_requests ORDER BY rowid") || jobs != monthlySQLRows(t, f.s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid") {
		t.Fatal("history GET or rejected resume rewrote durable tasks")
	}
}
