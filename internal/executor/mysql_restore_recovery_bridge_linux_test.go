//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
)

func TestMySQLWholeRecoveryRequestScopeMissingAndImmutable(t *testing.T) {
	_, j, base := wholeWorkFixture(t)
	req := wholeWorkRequest(j, "")
	if _, e := inspectMySQLWholeRecoveryRequestAt(t.Context(), base, j, req.ID, wholeWorkStopped); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("unknown request was not exact not-found", e)
	}
	if files, e := os.ReadDir(base); e != nil || len(files) != 0 {
		t.Fatal("read-only missing request created files", files, e)
	}
	fence := func(context.Context) error { return nil }
	submit := func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) error { return nil }
	first, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, req, fence, wholeWorkStopped, submit)
	if e != nil || first.Quiescent {
		t.Fatal("submission reply pretended to prove a stopped unit", first, e)
	}
	before, _ := os.ReadFile(filepath.Join(base, j.Operation.JobID+".controller.json"))
	observed, e := inspectMySQLWholeRecoveryRequestAt(t.Context(), base, j, req.ID, wholeWorkStopped)
	if e != nil || observed.RequestID != req.ID || observed.WorkerID != first.WorkerID || !observed.Quiescent || observed.OperationSHA != req.OperationSHA {
		t.Fatal("request-specific read did not preserve exact stopped worker", observed, e)
	}
	after, _ := os.ReadFile(filepath.Join(base, j.Operation.JobID+".controller.json"))
	if string(before) != string(after) {
		t.Fatal("observation rewrote controller")
	}
	secondReq := wholeWorkRequest(j, first.WorkerID)
	second, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, secondReq, fence, wholeWorkStopped, submit)
	if e != nil {
		t.Fatal(e)
	}
	old, e := inspectMySQLWholeRecoveryRequestAt(t.Context(), base, j, req.ID, wholeWorkStopped)
	if e != nil || old.WorkerID != first.WorkerID || old.LatestWorkerID != second.WorkerID || old.RequestID != req.ID {
		t.Fatal("old request was relabeled as the new worker", old, e)
	}
	if e := core.ValidateDatabaseRestoreRecoveryStatus(j.Operation, old, req.ID); e != nil {
		t.Fatal("actual Root fixture status did not satisfy shared Core protocol", e)
	}
}

func TestMySQLWholeRecoveryDamagedRequestIsNotMissing(t *testing.T) {
	_, j, base := wholeWorkFixture(t)
	req := wholeWorkRequest(j, "")
	if _, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, req, func(context.Context) error { return nil }, wholeWorkStopped, func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) error { return nil }); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(base, j.Operation.JobID+".controller.json")
	if e := os.WriteFile(path, []byte(`{"format":1,"unexpected":"do not re-create"}`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := inspectMySQLWholeRecoveryRequestAt(t.Context(), base, j, req.ID, wholeWorkStopped); e == nil || errors.Is(e, os.ErrNotExist) {
		t.Fatal("damaged controller was treated as absent", e)
	}
}
