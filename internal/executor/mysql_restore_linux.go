//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"time"
)

func inspectMySQLRestoreTarget(ctx context.Context, p mysqlRestoreRehearsalPlan) (mysqlRehearsalValidation, error) {
	return inspectMySQLRestoreImage(p.Request, func(sql string) (string, error) { return mysqlQuery(ctx, p.Operation.Server, sql) }, func(tool string, args []string, input io.Reader, output io.Writer) error {
		return mysqlCommand(ctx, p.Operation.Server, tool, args, input, output)
	})
}

// Caller owns the instance lock. Existing guards only reconcile their original
// data decision; they never re-import an interrupted source archive.
func runDatabaseRestore(ctx context.Context, op core.DatabaseOperation, add func(string)) (backup core.DatabaseBackup, status string, ret error) {
	status = "ready"
	if !validDatabaseRestoreOperation(op) {
		return backup, status, errors.New("恢复任务缺少有效原修订、归档或明确确认，请重新创建恢复任务")
	}
	if core.WholeInstanceDatabaseRestore(op.Restore) {
		return runManagedMySQLWholeRestore(ctx, op, add)
	}
	archiveLock, err := lockMySQLBackupUse(false)
	if err != nil {
		return backup, status, err
	}
	defer archiveLock.Close()
	if e := os.MkdirAll(mysqlOverwrites, 0700); e != nil {
		return backup, status, e
	}
	j, e := readOverwriteJournal(mysqlOverwrites, op.JobID)
	if e == nil {
		if !sameOverwriteOperation(j.Operation, op) {
			return backup, "needs_attention", errors.New("原恢复任务身份已变化")
		}
		if overwriteRecoveryAction(j.Phase) != "none" {
			if e = recoverOverwrite(ctx, mysqlOverwrites, &j, add); e != nil {
				return j.Backup, "needs_attention", e
			}
		}
		if e = finishDatabaseRestoreRehearsal(ctx, j, add); e != nil {
			add("原隔离清理尚未完成：" + e.Error())
		}
		return overwriteFinal(j)
	}
	if !errors.Is(e, os.ErrNotExist) {
		return backup, "needs_attention", e
	}
	plan, e := prepareRestoreRehearsalPlanAt(ctx, mysqlRestoreRehearsalPlans, mysqlBackups, op, op.Restore.CurrentTargetConditions)
	if e != nil {
		return backup, status, e
	}
	original, e := inspectMySQLRestoreEventState(ctx, func(c context.Context, sql string) (string, error) { return mysqlQuery(c, op.Server, sql) })
	if e != nil {
		return backup, status, e
	}
	j, e = inspectDatabaseReplacementTarget(ctx, op, true, &mysqlRestoreCutover{Plan: plan, OriginalEventState: original})
	if e != nil {
		return backup, status, e
	}
	if e = saveOverwriteJournal(mysqlOverwrites, j); e != nil {
		return backup, "needs_attention", e
	}
	status = "needs_attention"
	// Resolve the saved journal on every ordinary error. A rename may have
	// committed even when fsync reports failure; the published revision wins.
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		saved, err := readOverwriteJournal(mysqlOverwrites, op.JobID)
		if err != nil || !sameOverwriteOperation(saved.Operation, op) {
			status = "needs_attention"
			if ret == nil {
				ret = errors.New("原恢复决定无法核对")
			}
			return
		}
		if ret != nil {
			add("恢复执行未完成：" + ret.Error())
			if err = recoverOverwrite(cleanupCtx, mysqlOverwrites, &saved, add); err != nil {
				backup = saved.Backup
				status = "needs_attention"
				ret = errors.New("原恢复任务尚未完成数据/访问恢复：" + err.Error())
				return
			}
			backup, status, ret = overwriteFinal(saved)
		}
		if err = finishDatabaseRestoreRehearsal(cleanupCtx, saved, add); err != nil {
			add("原隔离演练停止/清理仍需核对：" + err.Error())
		}
	}()
	if e = pauseRestoreEvents(ctx, j); e != nil {
		return backup, status, e
	}
	candidate, e := overwriteCredential(mysqlOverwrites, op)
	if e != nil {
		return backup, status, e
	}
	if e = setOverwriteAccess(ctx, j, candidate, true); e != nil {
		return backup, status, e
	}
	if e = verifyOverwriteAccess(ctx, j, true, true); e != nil {
		return backup, status, e
	}
	if e = transitionOverwrite(mysqlOverwrites, &j, "secured"); e != nil {
		return backup, status, e
	}
	add("原计划与事件调度状态已持久保存，事件执行已排空，原应用连接已隔离")
	if e = func() error {
		unlock, err := mysqlReadLock(ctx, op.Server)
		if err != nil {
			return err
		}
		defer unlock()
		j.Before, err = fingerprintMySQL(ctx, op.Server, op.Database)
		if err != nil {
			return err
		}
		if err = saveOverwriteJournal(mysqlOverwrites, j); err != nil {
			return err
		}
		j.Backup, err = backupMySQLWithReadLock(ctx, op.Server, op.Database, core.DatabaseBackup{ID: op.JobID, DatabaseID: op.Database.ID, ServerID: op.Server.ID, CreatedAt: core.Now()})
		if err != nil {
			return err
		}
		file, _, err := openVerifiedBackup(ctx, mysqlBackups, j.Backup)
		if err != nil {
			return err
		}
		file.Close()
		return transitionOverwrite(mysqlOverwrites, &j, "backup_ready")
	}(); e != nil {
		return j.Backup, status, e
	}
	backup = j.Backup
	add("操作前一致性副本和指纹已保存，开始同版本独立实例演练原备份")
	rec, e := rehearseMySQLRestorePlanAt(ctx, mysqlRestoreRehearsalPlans, mysqlRehearsals, mysqlBackups, plan)
	if e != nil {
		return backup, status, e
	}
	if rec.Phase != "validated" || rec.Validation == nil {
		return backup, status, errors.New("原隔离演练尚未核验完成")
	}
	j.Restore.Validation = rec.Validation
	if e = saveOverwriteJournal(mysqlOverwrites, j); e != nil {
		return backup, status, e
	}
	if e = verifyRestoreRehearsalCurrentTarget(ctx, plan); e != nil {
		return backup, status, e
	}
	if _, e = rehearseMySQLRestorePlanAt(ctx, mysqlRestoreRehearsalPlans, mysqlRehearsals, mysqlBackups, plan); e != nil {
		return backup, status, e
	}
	if e = pauseRestoreEvents(ctx, j); e != nil {
		return backup, status, e
	}
	file, actual, e := openVerifiedBackup(ctx, mysqlBackups, op.Backup)
	if e != nil {
		return backup, status, e
	}
	defer file.Close()
	if !core.SameDatabaseBackup(actual, op.Backup) {
		return backup, status, errors.New("原恢复归档来源已改变")
	}
	if e = validateMySQLRestoreDefinerRequirements(ctx, op.Server, op.Backup); e != nil {
		return backup, status, e
	}
	if e = verifyMySQLRestoreAuthorization(ctx, plan); e != nil {
		return backup, status, e
	}
	if e = transitionOverwrite(mysqlOverwrites, &j, "importing"); e != nil {
		return backup, status, e
	}
	_, charset, collation, mode, _, _ := mySQLRehearsalSchemaConditions(plan.Request)
	if _, e = mysqlQuery(ctx, op.Server, "DROP DATABASE `"+op.Database.Name+"`;CREATE DATABASE `"+op.Database.Name+"` CHARACTER SET "+charset+" COLLATE "+collation+";\n"); e != nil {
		return backup, status, e
	}
	if e = mysqlCommand(ctx, op.Server, "mysql", []string{"--binary-mode", "--local-infile=0", "--database=" + op.Database.Name, "--init-command=SET SESSION sql_mode='" + mode + "'"}, file, io.Discard); e != nil {
		return backup, status, e
	}
	image, e := inspectMySQLRestoreTarget(ctx, plan)
	if e != nil {
		return backup, status, e
	}
	if image != *j.Restore.Validation {
		return backup, status, errors.New("实际目标的数据、对象或字符集与原隔离演练图像不同，未交付")
	}
	if e = verifyOverwriteAccess(ctx, j, true, true); e != nil {
		return backup, status, e
	}
	if j.Imported, e = fingerprintMySQL(ctx, op.Server, op.Database); e != nil {
		return backup, status, e
	}
	if e = transitionOverwrite(mysqlOverwrites, &j, "imported"); e != nil {
		return backup, status, e
	}
	add("实际目标与独立演练图像一致，正在提交修订、核对原凭据并恢复应用和事件调度")
	if e = commitOverwrite(ctx, mysqlOverwrites, &j, add); e != nil {
		return backup, status, e
	}
	return overwriteFinal(j)
}
