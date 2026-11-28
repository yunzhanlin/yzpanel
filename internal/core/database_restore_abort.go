package core

import (
	"context"
	"errors"
)

// A failed ORIGINAL Core task can close a missing Root admission. This endpoint
// cannot run restore SQL. It is intentionally distinct from POST jobs, which
// must never be repeated by a reconciliation pass after an ambiguous response.
func observeOrAbortUnacceptedDatabaseRestore(ctx context.Context, ex *ExecutorClient, op DatabaseOperation, result *DatabaseResult) error {
	if !WholeInstanceDatabaseRestore(op.Restore) || op.Action != "restore_database" || !ValidID(op.JobID) || op.PreviousDatabase == nil {
		return errors.New("未接收派发结案缺少原整实例操作")
	}
	path := "/v1/databases/jobs/" + op.JobID
	*result = DatabaseResult{}
	e := ex.Call(ctx, "GET", path, nil, result)
	if e == nil {
		if e = validObservedDatabaseRestoreFor(op, *result); e != nil {
			return e
		}
		if result.RestoreNoWork != nil || result.RestoreCleanup != nil || result.State != "failed" || result.DatabaseStatus != "needs_attention" {
			return nil
		}
	} else {
		var status *ExecutorHTTPError
		if !errors.As(e, &status) || status.Status != 404 {
			return e
		}
	}
	var discarded DatabaseResult
	postErr := ex.Call(ctx, "POST", "/v1/databases/restore-aborts/"+op.JobID, op, &discarded)
	// Once per pass, same immutable ID/payload. A lost control reply, bare
	// success or HTTP error cannot replace the following durable original GET.
	*result = DatabaseResult{}
	if e = ex.Call(ctx, "GET", path, nil, result); e == nil {
		return validObservedDatabaseRestoreFor(op, *result)
	}
	return errors.Join(postErr, e)
}

func reconcileDatabaseReplacementOnce(ctx context.Context, s *Store, ex *ExecutorClient, op DatabaseOperation) {
	var result DatabaseResult
	if WholeInstanceDatabaseRestore(op.Restore) {
		if observeOrAbortUnacceptedDatabaseRestore(ctx, ex, op, &result) == nil && (result.RestoreCleanup != nil || result.RestoreNoWork != nil) {
			_ = s.FinishDatabase(op, result)
		}
		return
	}
	if ex.Call(ctx, "GET", "/v1/databases/jobs/"+op.JobID, nil, &result) == nil && (result.State == "succeeded" || result.State == "failed") && result.DatabaseStatus == "ready" {
		_ = s.FinishDatabase(op, result)
	}
}
