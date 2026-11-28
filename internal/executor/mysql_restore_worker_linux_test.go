//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func wholeWorkFixture(t *testing.T) (mysqlWholeRestoreLifecycleFS, mysqlJob, string) {
	t.Helper()
	fs, original := wholeRecoveryJobFixture(t)
	j, e := prepareMySQLWholeRecoveryJobAt(t.Context(), fs.Data.Authority, original, func(context.Context) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	base := filepath.Join(fs.Data.Authority.State, "restore-workers")
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal(e)
	}
	return fs, j, base
}

func wholeWorkRequest(j mysqlJob, after string) MySQLWholeRecoveryRequest {
	return MySQLWholeRecoveryRequest{ID: core.ID(), AfterWorker: after, OperationSHA: core.DatabaseRestoreOperationSHA256(j.Operation)}
}

func wholeWorkStopped(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) (mysqlWholeRecoveryWorkerView, error) {
	return mysqlWholeRecoveryWorkerView{Missing: true, Stopped: true}, nil
}

func TestMySQLWholeWorkDurableRequestAndAmbiguousSubmission(t *testing.T) {
	_, j, base := wholeWorkFixture(t)
	req, submits, fences := wholeWorkRequest(j, ""), 0, 0
	fence := func(context.Context) error { fences++; return nil }
	submit := func(_ context.Context, c mysqlWholeRecoveryController, a mysqlWholeRecoveryAttempt) error {
		submits++
		saved, e := readMySQLWholeRecoveryControllerAt(base, j)
		if e != nil || !reflect.DeepEqual(saved, c) {
			t.Fatal("submission before durable controller", e)
		}
		w, e := readMySQLWholeRecoveryWorkReceiptAt(base, c, a)
		if e != nil || w.State != "dispatching" {
			t.Fatal("submission before durable receipt", e)
		}
		return errors.New("explicit lost submit reply")
	}
	s, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, req, fence, wholeWorkStopped, submit)
	if e != nil || s.State != "dispatch_unconfirmed" || !core.ValidID(s.WorkerID) || submits != 1 {
		t.Fatal(e, s, submits)
	}
	path := filepath.Join(base, j.Operation.JobID+".controller.json")
	before, _ := os.ReadFile(path)
	again, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, req, fence, wholeWorkStopped, submit)
	after, _ := os.ReadFile(path)
	if e != nil || again.WorkerID != s.WorkerID || string(before) != string(after) || submits != 1 || fences != 1 {
		t.Fatal("same request repeated submission or refreshed history", e)
	}
	newStart, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, wholeWorkRequest(j, ""), fence, wholeWorkStopped, submit)
	if e != nil || newStart.WorkerID != s.WorkerID || submits != 1 {
		t.Fatal("another start request implicitly resumed the old attempt", e)
	}
	req.AfterWorker = s.WorkerID
	if _, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, req, fence, wholeWorkStopped, submit); e == nil || submits != 1 {
		t.Fatal("same request ID changed its operation")
	}
}

func TestMySQLWholeWorkResumeRequiresExactPreviousAndEmptyHandles(t *testing.T) {
	_, j, base := wholeWorkFixture(t)
	submits := 0
	submit := func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) error {
		submits++
		return nil
	}
	fence := func(context.Context) error { return nil }
	first := wholeWorkRequest(j, "")
	s, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, first, fence, wholeWorkStopped, submit)
	if e != nil {
		t.Fatal(e)
	}
	resume := wholeWorkRequest(j, s.WorkerID)
	for _, view := range []mysqlWholeRecoveryWorkerView{{Active: true}, {}, {Missing: true}, {Active: true, Stopped: true}} {
		if _, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, resume, fence, func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) (mysqlWholeRecoveryWorkerView, error) {
			return view, nil
		}, submit); e == nil {
			t.Fatal("active or unknown old handle allowed resume", view)
		}
	}
	wrong := wholeWorkRequest(j, core.ID())
	if _, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, wrong, fence, wholeWorkStopped, submit); e == nil {
		t.Fatal("stale UI prior-worker accepted")
	}
	oldPath := filepath.Join(base, mysqlWholeRecoveryReceiptName(j.Operation.JobID, s.WorkerID))
	before, _ := os.ReadFile(oldPath)
	second, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, resume, fence, wholeWorkStopped, submit)
	if e != nil || submits != 2 || second.WorkerID == s.WorkerID {
		t.Fatal(e, submits)
	}
	repeat, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, resume, fence, wholeWorkStopped, submit)
	if e != nil || repeat.WorkerID != second.WorkerID || submits != 2 {
		t.Fatal("lost resume reply generated another attempt", e)
	}
	old, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, first, fence, wholeWorkStopped, submit)
	after, _ := os.ReadFile(oldPath)
	if e != nil || old.WorkerID != s.WorkerID || old.LatestWorkerID != second.WorkerID || string(before) != string(after) || submits != 2 {
		t.Fatal("old request relabelled as the latest worker", e)
	}
	if _, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, wholeWorkRequest(j, s.WorkerID), fence, wholeWorkStopped, submit); e == nil {
		t.Fatal("outdated resume replayed")
	}
}

func TestMySQLWholeWorkClosureUsesOriginalDurableProofAndKeepsLaterWrites(t *testing.T) {
	fs, j, base := wholeWorkFixture(t)
	fence := func(context.Context) error { return nil }
	s, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, wholeWorkRequest(j, ""), fence, wholeWorkStopped, func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(fs.Data.Authority.Jobs, j.Operation.JobID+".json")
	load := func() (mysqlJob, error) {
		var v mysqlJob
		e := mysqlMaintenancePrivateJSON(fs.Data.Authority.Jobs, filepath.Base(path), 2<<20, &v)
		return v, e
	}
	calls := 0
	recoverOriginal := func(ctx context.Context) (MySQLWholeRestoreRecoveryStatus, error) {
		calls++
		v, e := load()
		if e != nil {
			return MySQLWholeRestoreRecoveryStatus{}, e
		}
		return recoverMySQLWholeJobAt(ctx, fs.Data.Authority, v, fence, func(ctx context.Context) error { return closeMySQLWholeNoWorkAt(ctx, fs, v.Operation, fence) })
	}
	id := mysqlWholeRecoveryWorkerIdentity{PID: 123, StartTicks: 456, Invocation: core.ID()}
	if e := runMySQLWholeRecoveryWorkerAt(t.Context(), base, j, s.WorkerID, id, load, fence, recoverOriginal); e != nil {
		t.Fatal(e)
	}
	current, e := load()
	if e != nil || current.Recovery.Recovered == nil || current.Recovery.Original.Error != j.Recovery.Original.Error {
		t.Fatal("original failure or closure lost", e)
	}
	view, e := inspectMySQLWholeRecoveryWorkerAt(t.Context(), base, current, wholeWorkStopped)
	if e != nil || view.State != "completed" || view.Recovery.State != "recovered" || calls != 1 {
		t.Fatal("worker succeeded without original proof", e)
	}
	before, _ := os.ReadFile(path)
	later := current.Operation.Database
	later.Revision++
	later.LastJobID = core.ID()
	if e := writeJSON(filepath.Join(fs.Data.Authority.Config, later.ServerID, "databases", later.ID+".json"), later); e != nil {
		t.Fatal(e)
	}
	again, e := inspectMySQLWholeRecoveryWorkerAt(t.Context(), base, current, wholeWorkStopped)
	after, _ := os.ReadFile(path)
	if e != nil || again != view || string(before) != string(after) {
		t.Fatal("old work inspected or rewrote later data", e)
	}
	if e := runMySQLWholeRecoveryWorkerAt(t.Context(), base, current, s.WorkerID, id, load, fence, recoverOriginal); e == nil || calls != 1 {
		t.Fatal("completed worker executed again")
	}
}

func TestMySQLWholeWorkInterruptedRequestKeepsFirstFailureOnResume(t *testing.T) {
	fs, j, base := wholeWorkFixture(t)
	fence := func(context.Context) error { return nil }
	submit := func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) error { return nil }
	s, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, wholeWorkRequest(j, ""), fence, wholeWorkStopped, submit)
	if e != nil {
		t.Fatal(e)
	}
	load := func() (mysqlJob, error) {
		var v mysqlJob
		e := mysqlMaintenancePrivateJSON(fs.Data.Authority.Jobs, j.Operation.JobID+".json", 2<<20, &v)
		return v, e
	}
	id := mysqlWholeRecoveryWorkerIdentity{PID: 123, StartTicks: 456, Invocation: core.ID()}
	if e := runMySQLWholeRecoveryWorkerAt(t.Context(), base, j, s.WorkerID, id, load, fence, func(context.Context) (MySQLWholeRestoreRecoveryStatus, error) {
		return MySQLWholeRestoreRecoveryStatus{}, errors.New("explicit worker interruption")
	}); e == nil {
		t.Fatal("interruption became success")
	}
	oldPath := filepath.Join(base, mysqlWholeRecoveryReceiptName(j.Operation.JobID, s.WorkerID))
	old, _ := os.ReadFile(oldPath)
	resume := wholeWorkRequest(j, s.WorkerID)
	next, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, resume, fence, wholeWorkStopped, submit)
	if e != nil {
		t.Fatal(e)
	}
	if e := runMySQLWholeRecoveryWorkerAt(t.Context(), base, j, s.WorkerID, id, load, fence, func(context.Context) (MySQLWholeRestoreRecoveryStatus, error) {
		t.Fatal("late old worker callback")
		return MySQLWholeRestoreRecoveryStatus{}, nil
	}); e == nil {
		t.Fatal("late worker not fenced")
	}
	id.Invocation = core.ID()
	if e := runMySQLWholeRecoveryWorkerAt(t.Context(), base, j, next.WorkerID, id, load, fence, func(ctx context.Context) (MySQLWholeRestoreRecoveryStatus, error) {
		v, e := load()
		if e != nil {
			return MySQLWholeRestoreRecoveryStatus{}, e
		}
		return recoverMySQLWholeJobAt(ctx, fs.Data.Authority, v, fence, func(ctx context.Context) error { return closeMySQLWholeNoWorkAt(ctx, fs, v.Operation, fence) })
	}); e != nil {
		t.Fatal(e)
	}
	current, _ := load()
	after, _ := os.ReadFile(oldPath)
	if string(old) != string(after) || current.Recovery.Original.Error != j.Recovery.Original.Error {
		t.Fatal("old worker failure or original error overwritten")
	}
}

func TestMySQLWholeWorkRejectsFalseCompletionAndChangedHistory(t *testing.T) {
	fs, j, base := wholeWorkFixture(t)
	fence := func(context.Context) error { return nil }
	s, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, wholeWorkRequest(j, ""), fence, wholeWorkStopped, func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	load := func() (mysqlJob, error) {
		var v mysqlJob
		e := mysqlMaintenancePrivateJSON(fs.Data.Authority.Jobs, j.Operation.JobID+".json", 2<<20, &v)
		return v, e
	}
	if e := runMySQLWholeRecoveryWorkerAt(t.Context(), base, j, s.WorkerID, mysqlWholeRecoveryWorkerIdentity{PID: 123, StartTicks: 456, Invocation: core.ID()}, load, fence, func(context.Context) (MySQLWholeRestoreRecoveryStatus, error) {
		return MySQLWholeRestoreRecoveryStatus{State: "recovered"}, nil
	}); e == nil {
		t.Fatal("bare callback success accepted")
	}
	c, e := readMySQLWholeRecoveryControllerAt(base, j)
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"program", "recovery", "delete-history", "request", "duplicate-worker"} {
		t.Run(kind, func(t *testing.T) {
			bad := c
			bad.Attempts = append([]mysqlWholeRecoveryAttempt{}, c.Attempts...)
			switch kind {
			case "program":
				bad.Program = "/tmp/other"
			case "recovery":
				bad.RecoveryBinding = core.Hash("other")
			case "delete-history":
				bad.Attempts = nil
			case "request":
				bad.Attempts[0].Request.OperationSHA = core.Hash("other operation")
			case "duplicate-worker":
				bad.Attempts = append(bad.Attempts, bad.Attempts[0])
			}
			if saveMySQLWholeRecoveryControllerAt(base, j, bad) == nil {
				t.Fatal("original work history replaced")
			}
		})
	}
	a := c.Attempts[0]
	w, e := readMySQLWholeRecoveryWorkReceiptAt(base, c, a)
	if e != nil || w.State != "failed" {
		t.Fatal("bare success not retained as failure", e)
	}
	w.State, w.Error, w.RecoverySHA = "succeeded", "", core.Hash("invented closure")
	if saveMySQLWholeRecoveryWorkReceiptAt(base, c, a, w) == nil {
		t.Fatal("terminal failure changed to success")
	}
	t.Run("bounded-history", func(t *testing.T) {
		for len(c.Attempts) < 16 {
			last := c.Attempts[len(c.Attempts)-1]
			c.Attempts = append(c.Attempts, mysqlWholeRecoveryAttempt{ID: core.ID(), Request: wholeWorkRequest(j, last.ID), CreatedAt: core.Now()})
			if e := saveMySQLWholeRecoveryControllerAt(base, j, c); e != nil {
				t.Fatal(e)
			}
		}
		last := c.Attempts[len(c.Attempts)-1]
		c.Attempts = append(c.Attempts, mysqlWholeRecoveryAttempt{ID: core.ID(), Request: wholeWorkRequest(j, last.ID), CreatedAt: core.Now()})
		if saveMySQLWholeRecoveryControllerAt(base, j, c) == nil {
			t.Fatal("unbounded recovery attempts accepted")
		}
	})
}
