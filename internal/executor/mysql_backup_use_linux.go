//go:build linux

package executor

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"local/panel/internal/core"
	"os"
	"strings"
	"syscall"
)

// Deletion never waits while holding an instance lock; all acquisition here is
// nonblocking. Unfinished durable guards protect
// archives even after the original process dies.
func lockMySQLBackupUse(exclusive bool) (*os.File, error) {
	return lockMySQLBackupUseAt("/var/lib/panel-executor", exclusive)
}
func lockMySQLBackupUseAt(base string, exclusive bool) (*os.File, error) {
	// The executor's shared state parent is root-owned 0750. Its private
	// leaves remain 0600/0700; requiring the parent itself to be private
	// rejects a normal installation. Walk held, non-writable ancestors.
	root, e := openMariaDBCredentialRoot(base)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	fd, e := unix.Openat(int(root.Fd()), "mysql-backup-use.lock", unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "mysql-backup-use.lock")
	info, e := f.Stat()
	if e == nil {
		e = privateBackupEntry(info, false)
	}
	if e != nil {
		f.Close()
		return nil, e
	}
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if e = syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("数据库恢复或备份保留检查正在使用归档，请稍后核对")
	}
	return f, nil
}
func checkMySQLBackupRecoveryUse(ctx context.Context, b core.DatabaseBackup) error {
	if err := checkMySQLBackupMaintenanceWorkerUseAt(ctx, mysqlRestoreMaintenanceGuards, b); err != nil {
		return err
	}
	if err := checkMySQLBackupAdminUseAt(ctx, mysqlRestoreMaintenanceGuards, b); err != nil {
		return err
	}
	if err := checkMySQLBackupMaintenanceUseAt(ctx, mysqlRestoreMaintenanceGuards, b); err != nil {
		return err
	}
	if err := checkMySQLBackupPreparationUseAt(ctx, mysqlRestoreRehearsalPlans, b); err != nil {
		return err
	}
	for _, base := range []string{mysqlOverwrites, mysqlJobs} {
		root, e := importRoot(base)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		root.Close()
		entries, e := os.ReadDir(base)
		if e != nil {
			return e
		}
		for _, entry := range entries {
			if e = ctx.Err(); e != nil {
				return e
			}
			name := entry.Name()
			if !strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".credential.json") {
				continue
			}
			id := strings.TrimSuffix(name, ".json")
			if !core.ValidID(id) {
				return errors.New("数据库恢复目录存在未知记录，未删除归档")
			}
			if base == mysqlOverwrites {
				j, e := readOverwriteJournal(base, id)
				if e != nil {
					return e
				}
				if overwriteRecoveryAction(j.Phase) == "none" {
					continue
				}
				if j.Operation.Server.ID == b.ServerID && j.Operation.Database.ID == b.DatabaseID && (id == b.ID || j.Operation.Action == "restore_database" && j.Operation.Backup.ID == b.ID) {
					return errors.New("原恢复守卫仍引用此归档，未执行保留清理")
				}
			} else {
				j, e := readMySQLJob(id)
				if e != nil {
					return e
				}
				recovering, err := mysqlWholeRecoveryPending(j)
				if err != nil {
					return err
				}
				if recovering && j.Operation.Server.ID == b.ServerID && j.Operation.Database.ID == b.DatabaseID && (j.Operation.Backup.ID == b.ID || j.Operation.JobID == b.ID) {
					return errors.New("原独立恢复尚未结案，保留所选及操作前归档")
				}
				pending, e := mysqlDispatchAbortPendingAt(managedMySQLMaintenanceFS(), j)
				if e != nil {
					return e
				}
				if pending && j.Operation.Backup.ID == b.ID && j.Operation.Server.ID == b.ServerID && j.Operation.Database.ID == b.DatabaseID {
					return errors.New("原未接收派发取消尚未结案，保留所选归档")
				}
				if j.Operation.Action == "restore_database" && j.Operation.Backup.ID == b.ID && j.Operation.Server.ID == b.ServerID && j.Operation.Database.ID == b.DatabaseID && (j.Result.State == "queued" || j.Result.State == "running") {
					return errors.New("原恢复任务仍引用此归档，未删除")
				}
			}
		}
	}
	return nil
}
