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

func mysqlMaintenanceAdminClosedGuardAt(base string, g mysqlRestoreMaintenance) (bool, error) {
	r, e := readMySQLMaintenanceAdminAt(base, g.Operation.JobID)
	if errors.Is(e, os.ErrNotExist) {
		return false, nil // Legacy guard; an absent new receipt never closes it.
	}
	if e != nil {
		return false, e
	}
	if !mysqlMaintenanceAdminMatchesGuard(r, g) {
		return false, errors.New("原管理员与实例维护守卫不匹配，保留恢复引用")
	}
	if r.Phase != "retired" {
		return false, nil
	}
	if g.Phase != "released" || g.Decision == nil || r.Retirement == nil || r.Retirement.MaintenanceBinding != g.Binding || r.Retirement.Decision != *g.Decision {
		return false, errors.New("原管理员退役尚未绑定原数据/访问释放决定")
	}
	return true, nil
}

func mysqlMaintenanceAdminRecordsAt(ctx context.Context, base string) ([]mysqlMaintenanceAdminRecord, error) {
	root, e := importRoot(base)
	if errors.Is(e, os.ErrNotExist) {
		return []mysqlMaintenanceAdminRecord{}, nil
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
		return nil, errors.New("维护管理员目录超过完整核对上限")
	}
	out := []mysqlMaintenanceAdminRecord{}
	for _, entry := range entries {
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		if !strings.HasSuffix(entry.Name(), ".administrator.json") {
			continue
		}
		r, e := readMySQLMaintenanceAdminAt(base, strings.TrimSuffix(entry.Name(), ".administrator.json"))
		if e != nil {
			return nil, e
		}
		if r.Phase != "retired" {
			out = append(out, r)
		}
	}
	return out, nil
}

func mysqlMaintenanceAdminReferencesAt(ctx context.Context, base, release string) ([]core.RuntimeReference, error) {
	records, e := mysqlMaintenanceAdminRecordsAt(ctx, base)
	if e != nil {
		return nil, e
	}
	out := []core.RuntimeReference{}
	for _, r := range records {
		if release == "" || r.Operation.Server.ReleaseID == release {
			out = append(out, core.RuntimeReference{Kind: "mysql_restore_administrator", ID: r.Operation.JobID, Name: r.Operation.Database.Name + " · 原维护管理员创建/退役", State: r.Phase})
		}
	}
	return out, nil
}

func checkMySQLBackupAdminUseAt(ctx context.Context, base string, backup core.DatabaseBackup) error {
	records, e := mysqlMaintenanceAdminRecordsAt(ctx, base)
	if e != nil {
		return e
	}
	for _, r := range records {
		if (r.Operation.Backup.ID == backup.ID || r.Operation.JobID == backup.ID) && r.Operation.Database.ID == backup.DatabaseID && r.Operation.Server.ID == backup.ServerID {
			return errors.New("原维护管理员意图仍引用此归档，未执行保留清理")
		}
	}
	return nil
}
