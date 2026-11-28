//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type mysqlRestorePreparationClosed struct {
	Format        int    `json:"format"`
	IntentBinding string `json:"intent_binding"`
	ClosedAt      string `json:"closed_at"`
	Basis         string `json:"basis"`
}

func readRestorePreparationClosedAt(base string, p mysqlRestorePreparation) (mysqlRestorePreparationClosed, error) {
	var c mysqlRestorePreparationClosed
	raw, err := rehearsalPrivateBytes(base, p.Operation.JobID+".capture-closed.json", 4096)
	if err != nil {
		return c, err
	}
	if decodeNginxGuardObject(raw, &c) != nil || c.Format != 1 || c.IntentBinding != p.Binding || c.Basis != "original_dispatch_stopped_no_private_attempt_original_revision_unchanged" {
		return c, errors.New("原采集结案回执无效")
	}
	if _, err = time.Parse(time.RFC3339, c.ClosedAt); err != nil {
		return c, err
	}
	return c, nil
}

func restorePreparationPendingAt(base string, p mysqlRestorePreparation) (bool, error) {
	if _, err := readRestorePreparationClosedAt(base, p); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return true, err
	}
	plan, err := readRestoreRehearsalPlanAt(base, p.Operation.JobID)
	if err == nil {
		plain := plan.Request
		plain.Privileges = nil
		if plan.Format != 3 || !sameOverwriteOperation(plan.Operation, p.Operation) || plan.ConfirmedCurrentTarget != p.ConfirmedCurrentTarget || mysqlRehearsalBinding(plain) != mysqlRehearsalBinding(p.Request) {
			return true, errors.New("原采集意图与已发布计划不一致")
		}
		envelope, err := readMySQLRestorePrivilegeEnvelopeAt(base, p.Operation.JobID)
		if err != nil || envelope.Plan.Binding != plan.Binding || envelope.Context.Environment == nil || envelope.Context.Graph.Mode != mysqlAuthorizationDependencyInventory {
			return true, errors.New("原采集完整依赖计划未配套发布")
		}
		return false, nil // Normal job/maintenance/private-instance references own it.
	}
	if !errors.Is(err, os.ErrNotExist) {
		return true, err
	}
	return true, nil
}

func pendingRestorePreparationsAt(ctx context.Context, base string) ([]mysqlRestorePreparation, error) {
	root, err := importRoot(base)
	if errors.Is(err, os.ErrNotExist) {
		return []mysqlRestorePreparation{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	entries, err := directory.ReadDir(10001)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > 10000 {
		return nil, errors.New("恢复计划目录超过完整核对上限")
	}
	out := []mysqlRestorePreparation{}
	for _, entry := range entries {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".capture-intent.json") {
			continue
		}
		id := strings.TrimSuffix(name, ".capture-intent.json")
		p, err := readMySQLRestorePreparationAt(base, id)
		if err != nil {
			return nil, err
		}
		pending, err := restorePreparationPendingAt(base, p)
		if err != nil {
			return nil, err
		}
		if pending {
			out = append(out, p)
		}
	}
	return out, nil
}

func mysqlRestorePreparationReferencesAt(ctx context.Context, base, release string) ([]core.RuntimeReference, error) {
	plans, err := pendingRestorePreparationsAt(ctx, base)
	if err != nil {
		return nil, err
	}
	out := []core.RuntimeReference{}
	for _, p := range plans {
		if release == "" || p.Operation.Server.ReleaseID == release {
			out = append(out, core.RuntimeReference{Kind: "mysql_restore_preparation", ID: p.Operation.JobID, Name: p.Operation.Database.Name + " · 原依赖采集", State: "capturing"})
		}
	}
	return out, nil
}

func checkMySQLBackupPreparationUseAt(ctx context.Context, base string, b core.DatabaseBackup) error {
	plans, err := pendingRestorePreparationsAt(ctx, base)
	if err != nil {
		return err
	}
	for _, p := range plans {
		if p.Request.Backup.ID == b.ID && p.Request.Backup.DatabaseID == b.DatabaseID && p.Request.Backup.ServerID == b.ServerID {
			return errors.New("原依赖环境采集意图仍引用此归档，未执行保留清理")
		}
	}
	return nil
}

// Called only after the existing independent dispatcher/cgroup/revision fence.
// Closing retains every original intent/archive byte; it does not delete data.
func closeUnstartedRestorePreparationAt(base string, op core.DatabaseOperation) error {
	p, err := readMySQLRestorePreparationAt(base, op.JobID)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !sameOverwriteOperation(p.Operation, op) {
		return errors.New("原采集意图与结案任务身份不同")
	}
	if _, err = readRestorePreparationClosedAt(base, p); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeJSON(filepath.Join(base, op.JobID+".capture-closed.json"), mysqlRestorePreparationClosed{Format: 1, IntentBinding: p.Binding, ClosedAt: core.Now(), Basis: "original_dispatch_stopped_no_private_attempt_original_revision_unchanged"})
}

func failedRestorePreparationNeedsReconcileAt(base string, job mysqlJob) (bool, error) {
	if job.Result.State != "failed" || job.Result.DatabaseStatus != "ready" {
		return true, nil
	}
	p, err := readMySQLRestorePreparationAt(base, job.Operation.JobID)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !sameOverwriteOperation(p.Operation, job.Operation) {
		return false, errors.New("原失败任务与采集意图不符，未释放引用")
	}
	return restorePreparationPendingAt(base, p)
}
