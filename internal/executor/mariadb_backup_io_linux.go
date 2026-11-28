//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

// The directory and lock stay pinned for the complete upload/restore/backup.
// A permanent lock inode avoids two different locks after unlink/recreate.
func lockMariaDBBackupOperations(ctx context.Context, instanceID string) (*os.File, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	dir, err := createPrivateBackupDirectory(mariadbBackupsRoot, instanceID)
	if err != nil {
		return nil, nil, err
	}
	return lockMariaDBBackupDirectoryAt(dir)
}

// Deletion never creates an instance directory that disappeared meanwhile.
func lockExistingMariaDBBackupOperations(ctx context.Context, instanceID string) (*os.File, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	dir, err := openPrivateBackupDirectory(mariadbBackupsRoot, instanceID)
	if err != nil {
		return nil, nil, err
	}
	return lockMariaDBBackupDirectoryAt(dir)
}

func lockMariaDBBackupDirectoryAt(dir *os.File) (*os.File, func(), error) {
	fd, err := unix.Openat(int(dir.Fd()), "operations.lock", unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		dir.Close()
		return nil, nil, err
	}
	lock := os.NewFile(uintptr(fd), "operations.lock")
	info, err := lock.Stat()
	if err == nil {
		err = privateBackupEntry(info, false)
	}
	if err == nil {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		lock.Close()
		dir.Close()
		return nil, nil, fmt.Errorf("MariaDB 备份、导入、恢复或清理正在执行，或锁文件不可信: %w", err)
	}
	return dir, func() { _ = unix.Flock(fd, unix.LOCK_UN); lock.Close(); dir.Close() }, nil
}

func newMariaDBBackupFileAt(dir *os.File, name string) (*os.File, error) {
	if filepath.Base(name) != name || name == "." || name == ".." {
		return nil, errors.New("备份暂存文件名无效")
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func removeOwnMariaDBBackupFileAt(dir *os.File, name string, file *os.File) error {
	if err := sameBackupMemberAt(dir, name, file); err != nil {
		return err
	}
	if err := unix.Unlinkat(int(dir.Fd()), name, 0); err != nil {
		return err
	}
	return dir.Sync()
}

func publishMariaDBBackupMetadataAt(dir *os.File, backup core.MariaDBBackup) error {
	raw, err := json.Marshal(backup)
	if err != nil {
		return err
	}
	if !validMariaDBBackup(backup) {
		return errors.New("MariaDB 备份清单无效")
	}
	file, err := newMariaDBAnonymousAt(dir)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	if err != nil {
		return err
	}
	if err = unix.Linkat(int(file.Fd()), "", int(dir.Fd()), backup.ID+".json", unix.AT_EMPTY_PATH); err != nil {
		return err
	}
	return dir.Sync()
}

// Both descriptors have been verified before this function is reached. Validate
// their availability and rewind them before the first destructive SQL command.
// Tests exercise this same transaction with command adapters; production passes
// the actual MariaDB clients, never a path to reopen after DROP DATABASE.
func replaceMariaDBData(ctx context.Context, source, safety *os.File, recreate func(context.Context) error, importDump func(context.Context, io.Reader) error) error {
	return replaceMariaDBDataWithRollback(ctx, source, safety, recreate, importDump, importDump)
}

// Caller SQL and a verified panel safety backup use separate clients. The
// unrestricted restore path must never receive the uploaded descriptor.
func replaceMariaDBDataWithRollback(ctx context.Context, source, safety *os.File, recreate func(context.Context) error, importDump, rollbackDump func(context.Context, io.Reader) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if source == nil || safety == nil {
		return errors.New("MariaDB 恢复描述符缺失，数据库未改变")
	}
	for _, file := range []*os.File{source, safety} {
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("MariaDB 恢复描述符不可读取，数据库未改变: %w", err)
		}
	}
	err := recreate(ctx)
	if err == nil {
		err = importDump(ctx, source)
	}
	if err == nil {
		return nil
	}
	failed := err
	rollbackCtx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if _, err = safety.Seek(0, io.SeekStart); err == nil {
		err = recreate(rollbackCtx)
	}
	if err == nil {
		err = rollbackDump(rollbackCtx, safety)
	}
	if err == nil {
		return fmt.Errorf("MariaDB 导入或恢复失败，已用安全备份回滚: %w", failed)
	}
	return fmt.Errorf("MariaDB 导入或恢复失败且安全备份回滚失败: %v；回滚错误: %w", failed, err)
}
