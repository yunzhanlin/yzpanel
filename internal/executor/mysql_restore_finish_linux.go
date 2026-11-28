//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

// The data journal must already be closed. This function never imports data,
// publishes a revision, changes a password/grant, or repeats an unknown DROP.
// Caller still owns the original instance/runtime/archive locks and has waited
// for its own SQL clients. The independent cleanup worker additionally fences
// the canonical process after that process has exited.
func finishMySQLWholeRestoreAt(ctx context.Context, fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation, bootstrap, own mysqlRestoreQuery, authenticateOriginalApplication func(context.Context, mysqlRestoreMaintenance) error) (core.DatabaseResult, error) {
	var empty core.DatabaseResult
	if !validDatabaseRestoreOperation(op) || !core.WholeInstanceDatabaseRestore(op.Restore) {
		return empty, errors.New("收尾只接受原明确确认的整实例恢复任务")
	}
	a, e := readMySQLMaintenanceClosedDataAt(fs, op)
	if e != nil {
		return empty, e
	}
	r, e := readMySQLMaintenanceAdminAt(fs.Guards, op.JobID)
	if e != nil {
		return empty, e
	}
	g, e := readMySQLRestoreMaintenanceAt(fs.Guards, op.JobID)
	if e != nil {
		return empty, e
	}
	if r.Format != 2 || !sameOverwriteOperation(r.Operation, op) || !mysqlMaintenanceAdminMatchesGuard(r, g) {
		return empty, errors.New("原维护管理员与访问守卫不属于同一恢复任务")
	}
	if a.Journal != nil && a.Journal.Restore.Data != nil && (a.Journal.Restore.Data.AdministratorBinding != r.Binding || a.Journal.Restore.Data.MaintenanceBinding != g.Binding) {
		return empty, errors.New("原完整数据决定与管理员或访问守卫绑定不同，未释放访问")
	}
	if r.Phase == "dropping" || r.Phase == "retired" {
		// The original retirement is observation-only. In particular a stored
		// secret is not permission to launch another client after dropping.
		return publishMySQLRestoreCleanupPendingAt(fs, op)
	}
	if r.Phase != "ready" || r.Retirement != nil || bootstrap == nil || own == nil || authenticateOriginalApplication == nil {
		return empty, errors.New("原管理员、访问或应用认证尚未完整就绪，未退出维护")
	}
	archives, e := holdMySQLMaintenanceArchives(ctx, fs.Backups, a)
	if e != nil {
		return empty, e
	}
	defer func() {
		for _, file := range archives {
			file.Close()
		}
	}()
	if e = releaseMySQLRestoreMaintenanceAt(ctx, fs.Guards, op.JobID, a.Decision, own); e != nil {
		return empty, e
	}
	g, e = readMySQLRestoreMaintenanceAt(fs.Guards, op.JobID)
	if e != nil || g.Phase != "released" || g.Decision == nil || *g.Decision != a.Decision {
		return empty, errors.New("原访问恢复决定未持久确认，未删除管理员")
	}
	// The original root must authenticate only AFTER its owned lock is released.
	// This checks the complete original identity/authentication/global snapshot.
	if _, e = mysqlMaintenanceAdminOriginalSource(ctx, r, bootstrap); e != nil {
		return empty, e
	}
	if e = authenticateOriginalApplication(ctx, g); e != nil {
		return empty, errors.New("原应用认证未确认，保留管理员和原数据决定：" + e.Error())
	}
	retireErr := retireMySQLMaintenanceAdminSourceAt(ctx, fs.Guards, op.JobID, a.Decision, bootstrap, own)
	// A committed DROP with a lost reply may already have retired the account;
	// a still-present account remains dropping. Both use the same durable intent.
	// Errors before that intent do not create a pending/success receipt.
	result, publishErr := publishMySQLRestoreCleanupPendingAt(fs, op)
	return result, errors.Join(retireErr, publishErr)
}

func verifyMySQLWholeRestoreOriginalApplication(ctx context.Context, op core.DatabaseOperation, g mysqlRestoreMaintenance) error {
	if !sameOverwriteOperation(g.Operation, op) || g.Phase != "released" {
		return errors.New("原应用认证没有相同的已释放访问守卫")
	}
	credential, e := readDatabaseLifecycleCredential(op.Server, *op.PreviousDatabase)
	if e != nil {
		return e
	}
	// Only the pre-existing managed TCP identity is tested; original locked
	// identities stay locked. Their exact original authentication metadata and
	// all other hosts are checked by the complete ownership observation above.
	for _, a := range g.Original.Accounts {
		if a.Account.User == op.Database.Username && a.Account.Host == "127.0.0.1" {
			if a.Locked == "Y" {
				return nil
			}
			return importClient(ctx, op.Server, *op.PreviousDatabase, credential, strings.NewReader("SELECT DATABASE();\n"), io.Discard)
		}
	}
	return errors.New("原完整清单缺少既有托管应用身份，未猜测新账号")
}

func finishManagedMySQLWholeRestore(ctx context.Context, op core.DatabaseOperation) (core.DatabaseResult, error) {
	if e := reconcileMySQLWholeRestoreDataAt(ctx, managedMySQLWholeRestoreLifecycleFS(), op); e != nil {
		return core.DatabaseResult{}, e
	}
	privateErr := finishManagedMySQLWholeRestoreCandidate(ctx, op)
	r, e := readMySQLMaintenanceAdminAt(mysqlRestoreMaintenanceGuards, op.JobID)
	if e != nil {
		return core.DatabaseResult{}, e
	}
	result, finishErr := finishMySQLWholeRestoreAt(ctx, managedMySQLMaintenanceFS(), op, mysqlMaintenanceManagedBootstrapQuery(r), func(c context.Context, sql string) (string, error) {
		return mysqlMaintenanceAdminQueryAt(c, mysqlRestoreMaintenanceGuards, op.JobID, sql)
	}, func(c context.Context, g mysqlRestoreMaintenance) error {
		return verifyMySQLWholeRestoreOriginalApplication(c, op, g)
	})
	return result, errors.Join(privateErr, finishErr)
}

// Complete the original canonical job without overwriting a durable pending
// decision with the defer's local running/succeeded/failed copy. A receipt whose
// rename may have succeeded is also kept for original recovery, never replaced
// by a guessed failure. No-work/unknown preparation is deliberately attention
// until its independent exact no-work proof is implemented.
func finishMySQLWholeRestoreJobAt(ctx context.Context, fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation, originalErr error, closeOriginal func(context.Context) (core.DatabaseResult, error)) error {
	if !validDatabaseRestoreOperation(op) || !core.WholeInstanceDatabaseRestore(op.Restore) || closeOriginal == nil {
		return errors.New("原整实例任务收尾参数无效")
	}
	var original mysqlJob
	if e := mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &original); e != nil {
		return e
	}
	if !sameOverwriteOperation(original.Operation, op) {
		return errors.New("原任务载荷变化，未覆盖结果")
	}
	if original.Result.RestoreNoWork != nil {
		return core.ValidateDatabaseRestoreNoWork(op, original.Result)
	}
	if _, closed, e := observeMySQLWholeRestoreRetiredHistoryAt(ctx, fs, op, original); e != nil || closed {
		return errors.Join(originalErr, e) // Never compare a closed old job to a later revision.
	}
	if original.Result.State == core.DatabaseRestoreCleanupPending {
		_, e := readMySQLMaintenancePendingAuthorityAt(fs, op, original)
		return errors.Join(originalErr, e) // No SQL, new client or result write.
	}
	if original.Result.RestoreCleanup != nil || original.Result.State == "succeeded" {
		return errors.New("原任务已有其他结案结果，未替换")
	}
	result, closeErr := closeOriginal(ctx)
	var observed mysqlJob
	if e := mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &observed); e != nil || !sameOverwriteOperation(observed.Operation, op) {
		return errors.New("收尾后原任务无法核对，未覆盖结果")
	}
	if observed.Result.State == core.DatabaseRestoreCleanupPending {
		if _, e := readMySQLMaintenancePendingAuthorityAt(fs, op, observed); e != nil {
			return e
		}
		if result.RestoreCleanup != nil && !core.SameDatabaseRestoreCleanup(*result.RestoreCleanup, *observed.Result.RestoreCleanup) {
			return errors.New("收尾返回值与原持久决定不同，未覆盖")
		}
		return originalErr // The typed durable result decides data success/failure.
	}
	if _, e := readMySQLRestoreCleanupPendingAt(fs.Guards, op.JobID); !errors.Is(e, os.ErrNotExist) {
		return errors.Join(originalErr, closeErr, errors.New("原结案回执已存在或不明，保留原发布窗口未覆盖"))
	}
	if result.RestoreCleanup != nil || closeErr == nil {
		return errors.New("整实例收尾没有相同的持久外层任务，未伪称完成")
	}
	next := observed
	next.Result.State, next.Result.DatabaseStatus = "failed", "needs_attention"
	next.Result.Error = "原整实例恢复尚未完成访问与清理核对：" + errors.Join(originalErr, closeErr).Error()
	if reflect.DeepEqual(next, observed) {
		return errors.Join(originalErr, closeErr)
	}
	return errors.Join(originalErr, closeErr, writeJSON(filepath.Join(fs.Jobs, op.JobID+".json"), next))
}
