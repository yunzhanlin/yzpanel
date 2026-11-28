//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
)

// Retirement was verified before another operation could use this database.
// Reuse the original reservation-release proof rather than today's manifest,
// rows, credentials or retained archives. This grants no cleanup authority:
// an administrator not yet retired still uses the strict current-target path.
func observeMySQLWholeRestoreRetiredHistoryAt(ctx context.Context, fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation, job mysqlJob) (core.DatabaseResult, bool, error) {
	var empty core.DatabaseResult
	if job.Result.RestoreCleanup == nil {
		return empty, false, nil
	}
	if !sameOverwriteOperation(job.Operation, op) || core.ValidateDatabaseRestoreCleanup(op, job.Result) != nil {
		return empty, false, errors.New("原历史清理结果与操作不一致")
	}
	r, e := readMySQLMaintenanceAdminAt(fs.Guards, op.JobID)
	if e != nil {
		return empty, false, e
	}
	if r.Phase != "retired" {
		return empty, false, nil
	}
	if e = verifyMySQLWholeRestoreReservationReleasedAt(fs, job); e != nil {
		return empty, false, e
	}
	p, e := readMySQLRestoreCleanupPendingAt(fs.Guards, op.JobID)
	if e != nil {
		return empty, false, e
	}
	expected := mysqlRestoreCleanupReport(p, "pending", "not_dispatched")
	if !sameOverwriteOperation(p.Operation, op) || !core.SameDatabaseRestoreCleanup(*expected.RestoreCleanup, *job.Result.RestoreCleanup) || !core.SameDatabaseBackup(job.Result.Backup, p.Before) {
		return empty, false, errors.New("原历史任务与清理结案凭据不一致")
	}
	status, e := inspectMySQLMaintenanceWorkerAt(ctx, fs.Guards, op.JobID)
	if e != nil || !status.Retired || status.State != "completed" {
		return empty, false, errors.Join(e, errors.New("原历史管理员清理尚未核对完成"))
	}
	if e = fenceMySQLMaintenanceDispatch(ctx, op.JobID); e != nil {
		return empty, false, e
	}
	result := mysqlRestoreCleanupReport(p, "completed", status.State)
	result.Steps = job.Result.Steps
	if e = core.ValidateDatabaseRestoreCleanup(op, result); e != nil {
		return empty, false, e
	}
	return result, true, nil
}
