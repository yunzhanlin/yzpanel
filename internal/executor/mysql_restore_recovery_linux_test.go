//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func wholeRecoveryRuntimeFixture() *core.DatabaseRestoreRuntime {
	return &core.DatabaseRestoreRuntime{Format: 1, Protocol: core.MySQLWholeRestoreProtocol, Release: "0.1.0-dev.675-m444", CoreSHA256: core.Hash("fixture Core"), ExecutorSHA256: core.Hash("fixture Root")}
}

func wholeRecoveryJobFixture(t *testing.T) (mysqlWholeRestoreLifecycleFS, mysqlJob) {
	t.Helper()
	fs, op := wholeNoWorkFixtureWithRuntime(t, wholeRecoveryRuntimeFixture())
	var j mysqlJob
	if e := mysqlMaintenancePrivateJSON(fs.Data.Authority.Jobs, op.JobID+".json", 2<<20, &j); e != nil {
		t.Fatal(e)
	}
	return fs, j
}

func TestMySQLWholeRecoveryOriginalHistoryAndNoWorkClosure(t *testing.T) {
	fs, original := wholeRecoveryJobFixture(t)
	fence := func(context.Context) error { return nil }
	path := filepath.Join(fs.Data.Authority.Jobs, original.Operation.JobID+".json")
	called := 0
	s, e := recoverMySQLWholeJobAt(t.Context(), fs.Data.Authority, original, fence, func(c context.Context) error {
		called++
		var accepted mysqlJob
		if e := mysqlMaintenancePrivateJSON(fs.Data.Authority.Jobs, filepath.Base(path), 2<<20, &accepted); e != nil || accepted.Recovery == nil || !validMySQLWholeRecovery(original.Operation, *accepted.Recovery) || !reflect.DeepEqual(accepted.Recovery.Original, original.Result) || mysqlWholeRecoveryProducerFence(accepted) == nil {
			t.Fatal("no durable original history/late producer fence", e)
		}
		return closeMySQLWholeNoWorkAt(c, fs, original.Operation, fence)
	})
	if e != nil || called != 1 || s.State != "recovered" || s.Outcome != "original_preserved" || s.OriginalError != original.Result.Error {
		t.Fatal(e, s, called)
	}
	before, _ := os.ReadFile(path)
	var closed mysqlJob
	_ = json.Unmarshal(before, &closed)
	later := original.Operation.Database
	later.Revision++
	later.LastJobID = core.ID()
	if e = writeJSON(filepath.Join(fs.Data.Authority.Config, later.ServerID, "databases", later.ID+".json"), later); e != nil {
		t.Fatal(e)
	}
	noCallback := func(context.Context) error { t.Fatal("old recovery rescanned process or accepted writes"); return nil }
	s2, e := recoverMySQLWholeJobAt(t.Context(), fs.Data.Authority, closed, noCallback, noCallback)
	after, _ := os.ReadFile(path)
	if e != nil || s2 != s || string(before) != string(after) {
		t.Fatal("old immutable recovery observation changed", e, s2)
	}
}

func TestMySQLWholeRecoveryPendingCleanupRequiresDurableAuthority(t *testing.T) {
	fs, op, _ := cleanupPendingAuthorityFixtureWithRuntime(t, "completed", wholeRecoveryRuntimeFixture())
	var original mysqlJob
	if e := mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &original); e != nil {
		t.Fatal(e)
	}
	s, e := recoverMySQLWholeJobAt(t.Context(), fs, original, func(context.Context) error { return nil }, func(context.Context) error {
		_, e := publishMySQLRestoreCleanupPendingAt(fs, op)
		return e
	})
	if e != nil || s.State != "recovered" || s.Outcome != "committed" || s.CleanupState != "pending" || s.Revision != op.Database.Revision {
		t.Fatal(e, s)
	}
}

func TestMySQLWholeRecoveryInterruptedThenExplicitOriginalResume(t *testing.T) {
	fs, original := wholeRecoveryJobFixture(t)
	fence := func(context.Context) error { return nil }
	_, e := recoverMySQLWholeJobAt(t.Context(), fs.Data.Authority, original, fence, func(context.Context) error { return errors.New("explicit recovery interruption before closure") })
	if e == nil {
		t.Fatal("interruption became recovered")
	}
	path := filepath.Join(fs.Data.Authority.Jobs, original.Operation.JobID+".json")
	var pending mysqlJob
	_ = mysqlMaintenancePrivateJSON(fs.Data.Authority.Jobs, filepath.Base(path), 2<<20, &pending)
	if pending.Recovery == nil || pending.Recovery.Recovered != nil || !reflect.DeepEqual(pending.Recovery.Original, original.Result) {
		t.Fatal("original history lost after interruption")
	}
	binding := pending.Recovery.Binding
	pending.Result.Error = "later observer error must not replace first failure"
	if e = writeJSON(path, pending); e != nil {
		t.Fatal(e)
	}
	s, e := recoverMySQLWholeJobAt(t.Context(), fs.Data.Authority, pending, fence, func(c context.Context) error { return closeMySQLWholeNoWorkAt(c, fs, original.Operation, fence) })
	var completed mysqlJob
	_ = mysqlMaintenancePrivateJSON(fs.Data.Authority.Jobs, filepath.Base(path), 2<<20, &completed)
	if e != nil || s.State != "recovered" || s.OriginalError != original.Result.Error || completed.Recovery.Binding != binding {
		t.Fatal(e, s)
	}
}

func TestMySQLWholeRecoveryRejectsUnprovedOrChangedClosure(t *testing.T) {
	for _, kind := range []string{"bare-success", "invented-no-work", "changed-operation", "changed-history", "unknown-current-result"} {
		t.Run(kind, func(t *testing.T) {
			fs, original := wholeRecoveryJobFixture(t)
			path := filepath.Join(fs.Data.Authority.Jobs, original.Operation.JobID+".json")
			_, e := recoverMySQLWholeJobAt(t.Context(), fs.Data.Authority, original, func(context.Context) error { return nil }, func(context.Context) error {
				var j mysqlJob
				_ = mysqlMaintenancePrivateJSON(fs.Data.Authority.Jobs, filepath.Base(path), 2<<20, &j)
				switch kind {
				case "bare-success":
					j.Result = core.DatabaseResult{State: "succeeded", DatabaseStatus: "ready"}
				case "invented-no-work":
					op := j.Operation
					j.Result = core.DatabaseResult{State: "failed", DatabaseStatus: "ready", Error: "fake", RestoreNoWork: &core.DatabaseRestoreNoWork{Format: 1, JobID: op.JobID, Basis: core.DatabaseRestoreNoWorkBasis, OperationSHA256: core.DatabaseRestoreOperationSHA256(op), DatabaseSHA256: core.DatabaseRestoreOriginalSHA256(op), ReceiptBinding: core.Hash("not an actual proof"), Revision: op.PreviousDatabase.Revision}}
				case "changed-operation":
					j.Operation.Server.Port++
				case "changed-history":
					j.Recovery.Original.Error = "rewritten first failure"
				case "unknown-current-result":
					j.Result.State = "unknown"
				}
				return writeJSON(path, j)
			})
			if e == nil {
				t.Fatal("unproved recovery accepted")
			}
		})
	}
}

func TestMySQLWholeRecoveryFencesBeforeIntentAndRejectsTampering(t *testing.T) {
	fs, original := wholeRecoveryJobFixture(t)
	path := filepath.Join(fs.Data.Authority.Jobs, original.Operation.JobID+".json")
	before, _ := os.ReadFile(path)
	_, e := recoverMySQLWholeJobAt(t.Context(), fs.Data.Authority, original, func(context.Context) error { return errors.New("original dispatch live") }, func(context.Context) error { t.Fatal("live dispatch recovery"); return nil })
	after, _ := os.ReadFile(path)
	if e == nil || string(before) != string(after) {
		t.Fatal("live original changed intent")
	}
	_, _ = recoverMySQLWholeJobAt(t.Context(), fs.Data.Authority, original, func(context.Context) error { return nil }, func(context.Context) error { return errors.New("keep original prepared") })
	var pending mysqlJob
	_ = mysqlMaintenancePrivateJSON(fs.Data.Authority.Jobs, filepath.Base(path), 2<<20, &pending)
	for _, kind := range []string{"binding", "operation", "original-result", "original-hash", "completion"} {
		t.Run(kind, func(t *testing.T) {
			raw, _ := json.Marshal(pending)
			var bad mysqlJob
			_ = json.Unmarshal(raw, &bad)
			switch kind {
			case "binding":
				bad.Recovery.Binding = core.Hash("foreign")
			case "operation":
				bad.Operation.Database.Revision++
			case "original-result":
				bad.Recovery.Original.Error = "different"
			case "original-hash":
				bad.Recovery.OriginalJobSHA256 = core.Hash("different")
			case "completion":
				bad.Recovery.Recovered = &core.DatabaseResult{State: "succeeded"}
			}
			if _, e := wholeRecoveryStatus(bad); e == nil || mysqlWholeRecoveryProducerFence(bad) == nil {
				t.Fatal("corrupt history admitted")
			}
		})
	}
}

func TestMySQLWholeRecoveryReferencesRetainPendingAndRejectCorruption(t *testing.T) {
	fs, original := wholeRecoveryJobFixture(t)
	fence := func(context.Context) error { return nil }
	_, _ = recoverMySQLWholeJobAt(t.Context(), fs.Data.Authority, original, fence, func(context.Context) error { return errors.New("explicitly retained original") })
	path := filepath.Join(fs.Data.Authority.Jobs, original.Operation.JobID+".json")
	var j mysqlJob
	_ = mysqlMaintenancePrivateJSON(fs.Data.Authority.Jobs, filepath.Base(path), 2<<20, &j)
	if refs, e := mysqlWholeRecoveryReferencesAt(t.Context(), fs.Data.Authority.Jobs, original.Operation.Server.ReleaseID); e != nil || len(refs) != 1 || refs[0].ID != original.Operation.JobID {
		t.Fatal("interrupted original release was not retained", e, refs)
	}
	if refs, e := mysqlWholeRecoveryReferencesAt(t.Context(), fs.Data.Authority.Jobs, "mysql-8.4.11"); e != nil || len(refs) != 0 {
		t.Fatal("different release reference", e, refs)
	}
	bad := j
	r := *j.Recovery
	r.Binding = core.Hash("corrupt")
	bad.Recovery = &r
	_ = writeJSON(path, bad)
	if _, e := mysqlWholeRecoveryReferencesAt(t.Context(), fs.Data.Authority.Jobs, ""); e == nil {
		t.Fatal("corrupt original allowed update")
	}
	_ = writeJSON(path, j)
	if _, e := recoverMySQLWholeJobAt(t.Context(), fs.Data.Authority, j, fence, func(c context.Context) error { return closeMySQLWholeNoWorkAt(c, fs, j.Operation, fence) }); e != nil {
		t.Fatal(e)
	}
	if refs, e := mysqlWholeRecoveryReferencesAt(t.Context(), fs.Data.Authority.Jobs, ""); e != nil || len(refs) != 0 {
		t.Fatal("closed original still retained program", e, refs)
	}
}
