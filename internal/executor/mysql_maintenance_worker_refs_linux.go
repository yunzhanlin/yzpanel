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

// Retired credentials alone do not close a dispatched worker. A process may
// still be alive or its durable completion receipt may not have been saved.
func mysqlMaintenancePendingWorkersAt(ctx context.Context, base string) ([]mysqlMaintenanceAdminRecord, error) {
	root, e := importRoot(base)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	defer root.Close()
	dir, e := root.Open(".")
	if e != nil {
		return nil, e
	}
	defer dir.Close()
	entries, e := dir.ReadDir(10001)
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(entries) > 10000 {
		return nil, errors.New("维护工作目录超过完整核对上限")
	}
	pending := []mysqlMaintenanceAdminRecord{}
	for _, entry := range entries {
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		if !strings.HasSuffix(entry.Name(), ".administrator-worker.json") {
			continue
		}
		r, e := readMySQLMaintenanceAdminAt(base, strings.TrimSuffix(entry.Name(), ".administrator-worker.json"))
		if e != nil {
			return nil, e
		}
		c, e := readMySQLMaintenanceWorkAt(base, r)
		if e != nil {
			return nil, e
		}
		a := c.Attempts[len(c.Attempts)-1]
		w, e := readMySQLMaintenanceWorkReceiptAt(base, c, a)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return nil, e
		}
		if e == nil && w.State == "succeeded" {
			if e = verifyMySQLMaintenanceWorkSuccessAt(base, r, w); e != nil {
				return nil, e
			}
			// Never release a reference solely on MainPID=0 or a saved boolean.
			if e = mysqlMaintenanceWorkersStopped(ctx, c); e != nil {
				return nil, e
			}
			continue
		}
		pending = append(pending, r)
	}
	return pending, nil
}

func mysqlMaintenanceWorkerReferencesAt(ctx context.Context, base, release string) ([]core.RuntimeReference, error) {
	records, e := mysqlMaintenancePendingWorkersAt(ctx, base)
	if e != nil {
		return nil, e
	}
	out := []core.RuntimeReference{}
	for _, r := range records {
		if release == "" || r.Operation.Server.ReleaseID == release {
			out = append(out, core.RuntimeReference{Kind: "mysql_restore_administrator_worker", ID: r.Operation.JobID, Name: r.Operation.Database.Name + " · 原独立管理员清理", State: "pending"})
		}
	}
	return out, nil
}

func checkMySQLBackupMaintenanceWorkerUseAt(ctx context.Context, base string, b core.DatabaseBackup) error {
	records, e := mysqlMaintenancePendingWorkersAt(ctx, base)
	if e != nil {
		return e
	}
	for _, r := range records {
		if (r.Operation.Backup.ID == b.ID || r.Operation.JobID == b.ID) && r.Operation.Database.ID == b.DatabaseID && r.Operation.Server.ID == b.ServerID {
			return errors.New("原独立清理工作意图仍引用此归档，未执行保留清理")
		}
	}
	return nil
}
