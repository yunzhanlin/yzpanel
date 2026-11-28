//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"strings"
)

// This is checked again after acquiring the instance lock. A failed canonical
// worker does not surrender a whole-instance maintenance reservation. Root
// direct callers cannot bypass Core's transactional instance check.
func checkMySQLWholeRestoreInstanceUseAt(ctx context.Context, fs mysqlMaintenanceAuthorityFS, server, ownJob string) error {
	if !core.ValidID(server) || !core.ValidID(ownJob) {
		return errors.New("实例恢复占用检查身份无效")
	}
	admins, e := mysqlMaintenanceAdminRecordsAt(ctx, fs.Guards)
	if e != nil {
		return e
	}
	for _, r := range admins {
		if r.Operation.Server.ID == server && r.Operation.JobID != ownJob && core.WholeInstanceDatabaseRestore(r.Operation.Restore) && r.Phase != "retired" {
			return errors.New("本实例原整实例恢复的维护管理员尚未退役")
		}
	}
	root, e := importRoot(fs.Jobs)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer root.Close()
	directory, e := root.Open(".")
	if e != nil {
		return e
	}
	defer directory.Close()
	entries, e := directory.ReadDir(10001)
	if e != nil && !errors.Is(e, io.EOF) {
		return e
	}
	if len(entries) > 10000 {
		return errors.New("原实例任务清单超限，未跳过未结案恢复")
	}
	for _, entry := range entries {
		if e = ctx.Err(); e != nil {
			return e
		}
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !core.ValidID(id) {
			return errors.New("数据库任务目录含未知记录")
		}
		if id == ownJob {
			continue
		}
		var job mysqlJob
		if e = mysqlMaintenancePrivateJSON(fs.Jobs, entry.Name(), 2<<20, &job); e != nil {
			return e
		}
		op := job.Operation
		if op.JobID != id {
			return errors.New("原数据库任务归属不匹配")
		}
		if op.Server.ID != server || !core.WholeInstanceDatabaseRestore(op.Restore) {
			continue
		}
		if !validDatabaseRestoreOperation(op) {
			return errors.New("原整实例恢复记录不可核对")
		}
		if job.Recovery != nil && !validMySQLWholeRecovery(op, *job.Recovery) {
			return errors.New("原整实例独立恢复意图损坏，未释放占用")
		}
		if job.DispatchAbort != nil {
			if _, e = observeMySQLDispatchAbortAt(fs, job); e != nil {
				return e
			}
		}
		if _, proofErr := observeMySQLWholeNoWorkAt(fs, op); proofErr == nil {
			continue
		} else if !errors.Is(proofErr, os.ErrNotExist) {
			return proofErr
		}
		if job.Result.State == core.DatabaseRestoreCleanupPending {
			if e = verifyMySQLWholeRestoreReservationReleasedAt(fs, job); e == nil {
				continue
			}
			return e
		}
		return errors.New("本实例仍保留原整实例恢复的数据或访问决定，未开始其他任务")
	}
	return nil
}

// Release uses the immutable original closure, not today's database manifest.
// A later accepted operation may legitimately advance that manifest. This is
// only a reservation check; it cannot publish readiness or rewrite old results.
func verifyMySQLWholeRestoreReservationReleasedAt(fs mysqlMaintenanceAuthorityFS, job mysqlJob) error {
	op := job.Operation
	if e := core.ValidateDatabaseRestoreCleanup(op, job.Result); e != nil {
		return e
	}
	p, e := readMySQLRestoreCleanupPendingAt(fs.Guards, op.JobID)
	if e != nil || !sameOverwriteOperation(p.Operation, op) {
		return errors.New("原实例占用缺少同任务结案回执")
	}
	r, e := readMySQLMaintenanceAdminAt(fs.Guards, op.JobID)
	if e != nil || r.Phase != "retired" || r.Secret != "" || r.Binding != p.AdministratorBinding || r.Retirement == nil {
		return errors.New("原实例恢复管理员尚未证实退役")
	}
	if p.Format == 2 {
		if e = verifyMySQLPreMaintenanceRetirementAt(fs, p, r); e != nil {
			return e
		}
	} else {
		g, err := readMySQLRestoreMaintenanceAt(fs.Guards, op.JobID)
		if err != nil || g.Phase != "released" || g.Binding != p.MaintenanceBinding || !mysqlMaintenanceAdminMatchesGuard(r, g) || g.Decision == nil || *g.Decision != p.Decision || r.Retirement.Decision != p.Decision || r.Retirement.MaintenanceBinding != g.Binding || mysqlMaintenanceWorkRetirementSHA(r) != p.RetirementSHA {
			return errors.New("原实例退役与访问决定不一致")
		}
	}
	a := mysqlMaintenanceAuthority{Operation: op, Database: p.Database}
	j, e := readOverwriteJournal(fs.Overwrites, op.JobID)
	if e == nil {
		if !sameOverwriteOperation(j.Operation, op) || j.Restore == nil || overwriteRecoveryAction(j.Phase) != "none" || !core.SameDatabaseBackup(j.Backup, p.Before) {
			return errors.New("原实例数据决定尚未结案或已变化")
		}
		a.Journal = &j
	} else if !errors.Is(e, os.ErrNotExist) || p.Decision.Outcome != "original_preserved" || p.Before.ID != "" {
		return errors.New("原实例结案数据依据缺失")
	}
	if mysqlMaintenanceAuthorityDecision(a) != p.Decision {
		return errors.New("原实例结案数据图像摘要变化")
	}
	c := job.Result.RestoreCleanup
	expected := mysqlRestoreCleanupReport(p, "pending", "not_dispatched").RestoreCleanup
	if !core.SameDatabaseRestoreCleanup(*c, *expected) || !core.SameDatabaseBackup(job.Result.Backup, p.Before) {
		return errors.New("原实例外层结果与结案回执不一致")
	}
	return nil
}
