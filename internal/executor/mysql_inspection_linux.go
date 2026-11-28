//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"os"
	"syscall"
)

var errMySQLInspectionDeferred = errors.New("MySQL 实例当前不可核对")

func lockMySQLInspectionAt(jobs, serverID string) (*os.File, error) {
	if !core.ValidID(serverID) {
		return nil, errors.New("实例标识无效")
	}
	// Background observations must never open a connection while the original
	// maintenance operation owns the instance or block unrelated samples.
	name := serverID + ".lock"
	lock, err := mysqlMaintenanceStateLockAt(jobs, name, syscall.LOCK_SH)
	if errors.Is(err, os.ErrNotExist) {
		// A server created by offline recovery may predate its first SQL job.
		// Create the same protected lock inode that a normal job will use.
		if err = ensureMySQLMaintenanceManagedDirectoryAt(jobs); err == nil {
			lock, err = openMySQLStateLockAt(jobs, name, syscall.LOCK_SH, true)
		}
	}
	if err != nil {
		return nil, errMySQLInspectionDeferred
	}
	return lock, nil
}

func mysqlInspectionQuery(ctx context.Context, server core.DatabaseServer, sql string) (string, error) {
	lock, err := lockMySQLInspectionAt(mysqlJobs, server.ID)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	return mysqlQuery(ctx, server, sql)
}
