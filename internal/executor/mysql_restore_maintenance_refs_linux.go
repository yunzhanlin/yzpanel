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

func mysqlMaintenanceGuardsAt(ctx context.Context, base string) ([]mysqlRestoreMaintenance, error) {
	root, e := importRoot(base)
	if errors.Is(e, os.ErrNotExist) {
		return []mysqlRestoreMaintenance{}, nil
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
		return nil, errors.New("维护守卫目录超过完整核对上限")
	}
	out := []mysqlRestoreMaintenance{}
	for _, entry := range entries {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		if !strings.HasSuffix(entry.Name(), ".maintenance.json") {
			continue
		}
		g, e := readMySQLRestoreMaintenanceAt(base, strings.TrimSuffix(entry.Name(), ".maintenance.json"))
		if e != nil {
			return nil, e
		}
		closed, e := mysqlMaintenanceAdminClosedGuardAt(base, g)
		if e != nil {
			return nil, e
		}
		if closed {
			continue
		}
		// Even 'released' is retained: the encompassing protocol still owes a
		// proved original-login check and safe dedicated-admin teardown. A data
		// decision alone must never release the runtime/backup recovery reference.
		out = append(out, g)
	}
	return out, nil
}

func mysqlMaintenanceReferencesAt(ctx context.Context, base, release string) ([]core.RuntimeReference, error) {
	guards, e := mysqlMaintenanceGuardsAt(ctx, base)
	if e != nil {
		return nil, e
	}
	out := []core.RuntimeReference{}
	for _, g := range guards {
		if g.Operation.Server.ReleaseID == release {
			out = append(out, core.RuntimeReference{Kind: "mysql_restore_instance_maintenance", ID: g.Operation.JobID, Name: g.Operation.Database.Name + " · 实例维护与原访问恢复", State: g.Phase})
		}
	}
	return out, nil
}

func checkMySQLBackupMaintenanceUseAt(ctx context.Context, base string, b core.DatabaseBackup) error {
	guards, e := mysqlMaintenanceGuardsAt(ctx, base)
	if e != nil {
		return e
	}
	for _, g := range guards {
		if g.Operation.Backup.ID == b.ID && g.Operation.Backup.ServerID == b.ServerID && g.Operation.Backup.DatabaseID == b.DatabaseID {
			return errors.New("原实例维护守卫仍引用此归档，未执行保留清理")
		}
	}
	return nil
}
