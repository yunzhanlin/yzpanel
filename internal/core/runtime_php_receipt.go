package core

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"time"

	"local/panel/internal/runtimecatalog"
)

const nativeInstallObservationError = "无法核对原安装回执，构建结果待检查: "

// A timed-out observation does not change the executor's original build.
// Reconcile only an exact, reverified completion while the queue still owns it.
func (s *Store) reconcilePHPInstallReceipt(ctx context.Context, executor *ExecutorClient, job Job) bool {
	if executor == nil || job.Kind != "install_runtime" || job.State != "needs_attention" ||
		!strings.HasPrefix(job.Error, nativeInstallObservationError) {
		return false
	}
	release, known := runtimecatalog.Find(job.TargetID)
	if !known || release.Family != "php" {
		return false
	}
	var payload string
	err := s.DB.QueryRowContext(ctx, `SELECT payload FROM runtime_jobs
		WHERE id=? AND target_id=? AND kind='install_runtime' AND state='needs_attention'
		AND error=? AND updated_at=?`, job.ID, job.TargetID, job.Error, job.UpdatedAt).Scan(&payload)
	if err != nil {
		return false
	}
	attempt, err := readNativeInstallAttempt(payload)
	if err != nil || attempt.ID == "" {
		return false
	}

	var receipt struct {
		runtimeInstallObservation
		JobID                string `json:"job_id"`
		ReleaseID            string `json:"release_id"`
		VerifiedInstallation bool   `json:"verified_installation"`
	}
	endpoint := "/v1/runtimes/jobs/" + job.ID + "?verify_php_attempt=" + attempt.ID
	readCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	err = executor.Call(readCtx, "GET", endpoint, nil, &receipt)
	cancel()
	if err != nil ||
		receipt.JobID != job.ID || receipt.ReleaseID != job.TargetID || receipt.AttemptID != attempt.ID ||
		receipt.State != "succeeded" || receipt.Architecture != runtime.GOARCH || receipt.Error != "" || !receipt.VerifiedInstallation {
		return false
	}

	steps := append([]Step{}, job.Steps...)
	steps = append(steps, Step{Time: Now(), Message: job.Error})
	steps = append(steps, receipt.Steps...)
	steps = append(steps, Step{Time: Now(), Message: "已核对原安装回执和实际 PHP 程序，未发起新的构建"})
	history, err := json.Marshal(steps)
	if err != nil {
		return false
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false
	}
	defer tx.Rollback()
	stamp := Now()
	result, err := tx.ExecContext(ctx, `UPDATE runtime_jobs AS original SET state='succeeded',error='',steps=?,updated_at=?
		WHERE id=? AND target_id=? AND kind='install_runtime' AND state='needs_attention'
		AND payload=? AND error=? AND updated_at=?
		AND NOT EXISTS(SELECT 1 FROM runtime_jobs other WHERE other.id<>original.id
			AND other.target_id=original.target_id
			AND (other.state IN ('queued','running') OR other.rowid>original.rowid))
		AND NOT EXISTS(SELECT 1 FROM runtime_installations WHERE id=original.target_id AND status<>'installed')
		AND NOT EXISTS(SELECT 1 FROM runtime_native_retry_grants WHERE job_id=original.id)`,
		string(history), stamp, job.ID, job.TargetID, payload, job.Error, job.UpdatedAt)
	if err != nil {
		return false
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return false
	}
	if err := recordRuntimeInstallation(tx, release, receipt.Architecture, true); err != nil {
		return false
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_logs(actor,action,target,result,created_at)
		VALUES('executor','runtime.install.reconciled',?,'succeeded',?)`, job.TargetID, stamp); err != nil {
		return false
	}
	return tx.Commit() == nil
}
