//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
)

func TestMySQLWholeRecoveryNormalNoWorkAuthorityProjection(t *testing.T) {
	fs, op := wholeNoWorkFixtureWithRuntime(t, wholeRecoveryRuntimeFixture())
	path := filepath.Join(fs.Data.Authority.Jobs, op.JobID+".json")
	workers := privateFixtureDir(t)
	observer := func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) (mysqlWholeRecoveryWorkerView, error) {
		t.Fatal("normal closure invented a worker")
		return mysqlWholeRecoveryWorkerView{}, nil
	}
	var original mysqlJob
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(before, &original); e != nil {
		t.Fatal(e)
	}
	view, e := inspectMySQLWholeRecoveryWithOriginalResultAt(t.Context(), workers, fs.Data.Authority, original, observer)
	if e != nil || view.Recovery.State != "not_started" || view.State != "not_dispatched" || core.ValidateDatabaseRestoreRecoveryStatus(op, view, "") != nil {
		t.Fatal(view, e)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("readonly first view created recovery intent")
	}
	if e = closeMySQLWholeNoWorkAt(t.Context(), fs, op, func(context.Context) error { return nil }); e != nil {
		t.Fatal(e)
	}
	before, e = os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var closed mysqlJob
	if e = json.Unmarshal(before, &closed); e != nil {
		t.Fatal(e)
	}
	view, e = inspectMySQLWholeRecoveryWithOriginalResultAt(t.Context(), workers, fs.Data.Authority, closed, observer)
	if e != nil || view.Recovery.State != "recovered" || view.Recovery.DataBasis != "original_job_result" || view.Recovery.ResultState != "failed" || view.Recovery.OriginalState != "" || view.Recovery.OriginalError != "" || view.WorkerID != "" || view.State != "completed" || core.ValidateDatabaseRestoreRecoveryStatus(op, view, "") != nil {
		t.Fatal("normal proof was called an unstarted recovery or fabricated worker", view, e)
	}
	after, _ = os.ReadFile(path)
	if string(before) != string(after) || closed.Recovery != nil {
		t.Fatal("projection rewrote normal job or created original recovery history")
	}
	entries, _ := os.ReadDir(workers)
	if len(entries) != 0 {
		t.Fatal("normal result projection created a worker/controller")
	}
	if e = os.Remove(noWorkProofPath(fs, op)); e != nil {
		t.Fatal(e)
	}
	if _, e = inspectMySQLWholeRecoveryWithOriginalResultAt(t.Context(), workers, fs.Data.Authority, closed, observer); e == nil {
		t.Fatal("outer typed result replaced missing durable authority")
	}
}

func TestMySQLWholeRecoveryNormalProjectionRefusesDamagedController(t *testing.T) {
	fs, op := wholeNoWorkFixtureWithRuntime(t, wholeRecoveryRuntimeFixture())
	if e := closeMySQLWholeNoWorkAt(t.Context(), fs, op, func(context.Context) error { return nil }); e != nil {
		t.Fatal(e)
	}
	var job mysqlJob
	if e := mysqlMaintenancePrivateJSON(fs.Data.Authority.Jobs, op.JobID+".json", 2<<20, &job); e != nil {
		t.Fatal(e)
	}
	base := privateFixtureDir(t)
	path := filepath.Join(base, op.JobID+".controller.json")
	if e := os.WriteFile(path, []byte(`{"unknown":true}`), 0600); e != nil {
		t.Fatal(e)
	}
	_, e := inspectMySQLWholeRecoveryWithOriginalResultAt(t.Context(), base, fs.Data.Authority, job, func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) (mysqlWholeRecoveryWorkerView, error) {
		t.Fatal("damaged controller reached process observer")
		return mysqlWholeRecoveryWorkerView{}, nil
	})
	if e == nil {
		t.Fatal("normal data closure hid a damaged existing controller")
	}
}

func TestMySQLWholeRecoveryNormalCleanupAuthorityProjection(t *testing.T) {
	for _, phase := range []string{"completed", "rolled_back", "preserved"} {
		t.Run(phase, func(t *testing.T) {
			fs, op, _ := cleanupPendingAuthorityFixtureWithRuntime(t, phase, wholeRecoveryRuntimeFixture())
			if _, e := publishMySQLRestoreCleanupPendingAt(fs, op); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(fs.Jobs, op.JobID+".json")
			before, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			var job mysqlJob
			if e = json.Unmarshal(before, &job); e != nil {
				t.Fatal(e)
			}
			view, e := inspectMySQLWholeRecoveryWithOriginalResultAt(t.Context(), privateFixtureDir(t), fs, job, func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) (mysqlWholeRecoveryWorkerView, error) {
				t.Fatal("normal cleanup fabricated recovery worker")
				return mysqlWholeRecoveryWorkerView{}, nil
			})
			if e != nil || view.Recovery.State != "recovered" || view.Recovery.DataBasis != "original_job_result" || view.Recovery.ResultState != "cleanup_pending" || view.Recovery.CleanupState != "pending" || view.WorkerID != "" || view.Recovery.OriginalState != "" || core.ValidateDatabaseRestoreRecoveryStatus(op, view, "") != nil {
				t.Fatal(view, e)
			}
			after, _ := os.ReadFile(path)
			if string(before) != string(after) || job.Recovery != nil {
				t.Fatal("normal cleanup observation rewrote original task")
			}
		})
	}
}
