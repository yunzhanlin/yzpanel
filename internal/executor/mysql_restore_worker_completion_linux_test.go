//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func wholeClosedCompletionFixture(t *testing.T, phase string) (mysqlMaintenanceAuthorityFS, mysqlJob, string, MySQLWholeRecoveryRequest, *maintenanceAdminModel) {
	t.Helper()
	fs, op, model := cleanupPendingAuthorityFixtureWithRuntime(t, phase, wholeRecoveryRuntimeFixture())
	var original mysqlJob
	if e := mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &original); e != nil {
		t.Fatal(e)
	}
	j, e := prepareMySQLWholeRecoveryJobAt(t.Context(), fs, original, func(context.Context) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	base := privateFixtureDir(t)
	req := wholeWorkRequest(j, "")
	if _, e = startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, req, func(context.Context) error { return nil }, wholeWorkStopped, func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) error { return nil }); e != nil {
		t.Fatal(e)
	}
	if _, e = publishMySQLRestoreCleanupPendingAt(fs, op); e != nil {
		t.Fatal(e)
	}
	if e = mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &j); e != nil {
		t.Fatal(e)
	}
	return fs, j, base, req, model
}

func TestMySQLWholeRecoveryClosedMetadataKeepsWorkerAndOriginalHistory(t *testing.T) {
	for _, phase := range []string{"completed", "rolled_back", "preserved"} {
		t.Run(phase, func(t *testing.T) {
			fs, j, base, req, model := wholeClosedCompletionFixture(t, phase)
			fence := func(context.Context) error { return nil }
			if _, e := completeMySQLWholeRecoveryDataAt(t.Context(), base, fs, j, req, fence, wholeWorkStopped); e == nil {
				t.Fatal("pending retirement was declared ready")
			}
			a, e := readMySQLMaintenanceClosedDataAt(fs, j.Operation)
			if e != nil {
				t.Fatal(e)
			}
			model.keepDrop = false
			if e = resumeMySQLMaintenanceAdminRetirementAt(t.Context(), fs.Guards, j.Operation.JobID, core.ID(), a.Decision, model.bootstrap, fence); e != nil {
				t.Fatal(e)
			}
			controller, e := readMySQLWholeRecoveryControllerAt(base, j)
			if e != nil {
				t.Fatal(e)
			}
			worker := controller.Attempts[0]
			cp := filepath.Join(base, j.Operation.JobID+".controller.json")
			wp := filepath.Join(base, mysqlWholeRecoveryReceiptName(j.Operation.JobID, worker.ID))
			cb, _ := os.ReadFile(cp)
			wb, _ := os.ReadFile(wp)
			before := *j.Recovery
			view, e := completeMySQLWholeRecoveryDataAt(t.Context(), base, fs, j, req, fence, wholeWorkStopped)
			if e != nil || view.Recovery.State != "recovered" || view.Recovery.CleanupState != "completed" || view.WorkerState != "dispatching" || view.State != "dispatch_unconfirmed" || core.ValidateDatabaseRestoreRecoveryStatus(j.Operation, view, req.ID) != nil {
				t.Fatal("data completion invented a successful worker", view, e)
			}
			var done mysqlJob
			path := filepath.Join(fs.Jobs, j.Operation.JobID+".json")
			if e = mysqlMaintenancePrivateJSON(fs.Jobs, j.Operation.JobID+".json", 2<<20, &done); e != nil {
				t.Fatal(e)
			}
			if !reflect.DeepEqual(done.Recovery.Original, before.Original) || done.Recovery.Binding != before.Binding || !reflect.DeepEqual(done.Result, j.Result) {
				t.Fatal("original error/result/history rewritten")
			}
			closed, _ := os.ReadFile(path)
			// Later accepted revisions must not be rescanned on a repeated receipt.
			if e = os.Remove(filepath.Join(fs.Config, j.Operation.Server.ID, "databases", j.Operation.Database.ID+".json")); e != nil {
				t.Fatal(e)
			}
			again, e := completeMySQLWholeRecoveryDataAt(t.Context(), base, fs, done, req, func(context.Context) error { t.Fatal("repeated closure fenced later data"); return nil }, wholeWorkStopped)
			if e != nil || again != view {
				t.Fatal("repeated original closure changed", again, e)
			}
			for p, b := range map[string][]byte{cp: cb, wp: wb, path: closed} {
				after, _ := os.ReadFile(p)
				if string(after) != string(b) {
					t.Fatal("readonly repeat changed durable bytes", p)
				}
			}
			// The closed marker also fences a genuinely late dispatched worker.
			leases := 0
			e = runMySQLWholeRecoveryWorkerAt(t.Context(), base, done, worker.ID, mysqlWholeRecoveryWorkerIdentity{PID: 42, StartTicks: 7, Invocation: core.ID()}, func() (mysqlJob, error) { return done, nil }, func(context.Context) error { leases++; return nil }, func(context.Context) (MySQLWholeRestoreRecoveryStatus, error) {
				t.Fatal("late worker resumed closed data")
				return MySQLWholeRestoreRecoveryStatus{}, nil
			})
			if e == nil || leases != 0 {
				t.Fatal("closed data admitted a late worker")
			}
			after, _ := os.ReadFile(wp)
			if string(after) != string(wb) {
				t.Fatal("late worker refreshed historical receipt")
			}
		})
	}
}

func TestMySQLWholeRecoveryClosedMetadataRejectsActiveAndDifferentRequest(t *testing.T) {
	fs, j, base, req, model := wholeClosedCompletionFixture(t, "completed")
	a, e := readMySQLMaintenanceClosedDataAt(fs, j.Operation)
	if e != nil {
		t.Fatal(e)
	}
	model.keepDrop = false
	if e = resumeMySQLMaintenanceAdminRetirementAt(t.Context(), fs.Guards, j.Operation.JobID, core.ID(), a.Decision, model.bootstrap, func(context.Context) error { return nil }); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(fs.Jobs, j.Operation.JobID+".json")
	before, _ := os.ReadFile(path)
	for _, kind := range []string{"active", "unknown", "other-request", "changed-operation", "changed-after", "missing-controller", "producer-active"} {
		t.Run(kind, func(t *testing.T) {
			got, observe := req, mysqlWholeRecoveryWorkerObserver(wholeWorkStopped)
			fence := func(context.Context) error { return nil }
			workerBase := base
			switch kind {
			case "active":
				observe = func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) (mysqlWholeRecoveryWorkerView, error) {
					return mysqlWholeRecoveryWorkerView{Active: true}, nil
				}
			case "unknown":
				observe = func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) (mysqlWholeRecoveryWorkerView, error) {
					return mysqlWholeRecoveryWorkerView{}, nil
				}
			case "other-request":
				got.ID = core.ID()
			case "changed-operation":
				got.OperationSHA = core.Hash("other operation")
			case "changed-after":
				got.AfterWorker = core.ID()
			case "missing-controller":
				workerBase = privateFixtureDir(t)
			case "producer-active":
				fence = func(context.Context) error { return errors.New("original producer is still active") }
			}
			if _, e := completeMySQLWholeRecoveryDataAt(t.Context(), workerBase, fs, j, got, fence, observe); e == nil {
				t.Fatal("unsafe metadata completion accepted", kind)
			}
			after, _ := os.ReadFile(path)
			if string(after) != string(before) {
				t.Fatal("rejected metadata request modified original job")
			}
		})
	}
}

func TestMySQLWholeRecoveryClosedNoWorkMetadata(t *testing.T) {
	fs, j, base := wholeWorkFixture(t)
	req := wholeWorkRequest(j, "")
	fence := func(context.Context) error { return nil }
	if _, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, req, fence, wholeWorkStopped, func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) error { return nil }); e != nil {
		t.Fatal(e)
	}
	if e := closeMySQLWholeNoWorkAt(t.Context(), fs, j.Operation, fence); e != nil {
		t.Fatal(e)
	}
	var latest mysqlJob
	if e := mysqlMaintenancePrivateJSON(fs.Data.Authority.Jobs, j.Operation.JobID+".json", 2<<20, &latest); e != nil {
		t.Fatal(e)
	}
	view, e := completeMySQLWholeRecoveryDataAt(t.Context(), base, fs.Data.Authority, latest, req, fence, wholeWorkStopped)
	if e != nil || view.Recovery.State != "recovered" || view.Recovery.Outcome != "original_preserved" || view.Recovery.CleanupState != "" || view.WorkerState != "dispatching" {
		t.Fatal("no-work closure fabricated cleanup or worker execution", view, e)
	}
}

func TestMySQLWholeRecoveryCompletionRouteHasNoWorkerDispatch(t *testing.T) {
	m := http.NewServeMux()
	id := core.ID()
	req := MySQLWholeRecoveryRequest{ID: core.ID(), OperationSHA: core.Hash("same original operation")}
	raw, _ := json.Marshal(req)
	calls := 0
	mysqlWholeRecoveryCompletionRoutesUsing(m, func(_ context.Context, job string, got MySQLWholeRecoveryRequest) (MySQLWholeRecoveryWorkStatus, error) {
		calls++
		if job != id || got != req {
			t.Fatal("metadata request changed")
		}
		return MySQLWholeRecoveryWorkStatus{}, nil
	})
	url := "/v1/databases/jobs/" + id + "/restore-recovery/complete"
	for _, body := range []string{`{}`, strings.TrimSuffix(string(raw), "}") + `,"force":true}`, string(raw) + `{}`, string(raw) + strings.Repeat(" ", 4096)} {
		w := httptest.NewRecorder()
		m.ServeHTTP(w, httptest.NewRequest("POST", url, strings.NewReader(body)))
		if w.Code != 400 || calls != 0 {
			t.Fatal("unknown or excessive metadata body reached mutation", w.Code)
		}
	}
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest("POST", url, strings.NewReader(string(raw))))
	if w.Code != 202 || calls != 1 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, calls)
	}
}
