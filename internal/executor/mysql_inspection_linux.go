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
	// Do not connect while another job owns the instance or wait behind it.
	lock, err := lockMySQLInstanceAt(jobs, serverID, syscall.LOCK_SH)
	if err != nil {
		return nil, errMySQLInspectionDeferred
	}
	return lock, nil
}

func lockMySQLInstanceAt(jobs, serverID string, mode int) (*os.File, error) {
	if !core.ValidID(serverID) {
		return nil, errors.New("实例标识无效")
	}
	name := serverID + ".lock"
	lock, err := mysqlMaintenanceStateLockAt(jobs, name, mode)
	if errors.Is(err, os.ErrNotExist) {
		// Offline recovery can restore an instance before its first SQL job.
		if err = ensureMySQLMaintenanceManagedDirectoryAt(jobs); err == nil {
			lock, err = openMySQLStateLockAt(jobs, name, mode, true)
		}
	}
	return lock, err
}

func mysqlInspectionQuery(ctx context.Context, server core.DatabaseServer, sql string) (string, error) {
	lock, err := lockMySQLInspectionAt(mysqlJobs, server.ID)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	return mysqlQuery(ctx, server, sql)
}
