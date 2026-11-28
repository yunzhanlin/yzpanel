//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// This is explicitly a pre-maintenance closure, not a no-SQL/no-administrator
// proof. CREATE USER may have committed partially. It authorizes only retirement
// of the original owned temporary identity, never completion of its grants or
// replay of the restore. An absent maintenance binding stays absent.
type mysqlWholePreMaintenance struct {
	Format               int                      `json:"format"`
	Operation            core.DatabaseOperation   `json:"operation"`
	Database             core.Database            `json:"database"`
	Instance             mysqlManifest            `json:"instance"`
	AdministratorBinding string                   `json:"administrator_binding"`
	Decision             mysqlMaintenanceDecision `json:"decision"`
	PrivateInventorySHA  string                   `json:"private_inventory_SHA256"`
	BootID               string                   `json:"boot_id"`
	CreatedAt            string                   `json:"created_at"`
	Binding              string                   `json:"binding"`
}

func mysqlPreMaintenanceBinding(p mysqlWholePreMaintenance) string {
	p.Binding = ""
	raw, _ := json.Marshal(p)
	return core.Hash(string(raw))
}

func validMySQLPreMaintenance(p mysqlWholePreMaintenance) bool {
	if p.Format != 1 || !validDatabaseRestoreOperation(p.Operation) || !core.WholeInstanceDatabaseRestore(p.Operation.Restore) || !sameLifecycleDatabase(p.Database, *p.Operation.PreviousDatabase) || !sameMySQLMaintenanceManagedServer(p.Instance, p.Operation.Server) || !validMySQLPrivilegeSHA(p.AdministratorBinding) || !validMySQLPrivilegeSHA(p.PrivateInventorySHA) || p.Binding != mysqlPreMaintenanceBinding(p) || len(p.BootID) != 36 || !core.ValidID(strings.ReplaceAll(p.BootID, "-", "")) {
		return false
	}
	a := mysqlMaintenanceAuthority{Operation: p.Operation, Database: p.Database}
	_, e := time.Parse(time.RFC3339, p.CreatedAt)
	return e == nil && p.Decision == mysqlMaintenanceAuthorityDecision(a)
}

func readMySQLPreMaintenanceAt(fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation) (mysqlWholePreMaintenance, error) {
	var p mysqlWholePreMaintenance
	raw, e := rehearsalPrivateBytes(fs.Guards, op.JobID+".preparation-closed.json", 128<<10)
	if e != nil {
		return p, e
	}
	if decodeNginxGuardObject(raw, &p) != nil || !validMySQLPreMaintenance(p) || !sameOverwriteOperation(p.Operation, op) {
		return p, errors.New("原维护前结案依据不完整或绑定变化")
	}
	return p, nil
}

func verifyMySQLPreMaintenanceRetirementAt(fs mysqlMaintenanceAuthorityFS, p mysqlRestoreCleanupPending, r mysqlMaintenanceAdminRecord) error {
	proof, e := readMySQLPreMaintenanceAt(fs, p.Operation)
	if e != nil {
		return e
	}
	if proof.Binding != p.PreparationBinding || proof.AdministratorBinding != r.Binding || r.Binding != p.AdministratorBinding || proof.Decision != p.Decision || !sameLifecycleDatabase(proof.Database, p.Database) || r.Format != 2 || !sameOverwriteOperation(r.Operation, p.Operation) || r.Phase != "dropping" && r.Phase != "retired" || r.Retirement == nil || r.Retirement.Decision != p.Decision || r.Retirement.MaintenanceBinding != "" || mysqlMaintenanceWorkRetirementSHA(r) != p.RetirementSHA {
		return errors.New("原维护前退役依据或清理决定变化")
	}
	if _, e = readMySQLRestoreMaintenanceAt(fs.Guards, p.Operation.JobID); !errors.Is(e, os.ErrNotExist) {
		return errors.New("维护守卫存在或不明，不能按未进入维护结案")
	}
	return nil
}

// Caller owns the original runtime/archive/instance locks. Only the fixed
// independent recovery wrapper supplies the canonical process/cgroup fence.
// The proof is durable before the first retirement statement. Reentry uses
// that exact proof; unknown DROP outcomes use the existing independent worker.
func closeMySQLWholePreMaintenanceAt(ctx context.Context, fs mysqlWholeRestoreLifecycleFS, op core.DatabaseOperation, fence func(context.Context) error, bootstrap, own mysqlRestoreQuery) (core.DatabaseResult, error) {
	var empty core.DatabaseResult
	afs := fs.Data.Authority
	if !validDatabaseRestoreOperation(op) || !core.WholeInstanceDatabaseRestore(op.Restore) || fence == nil || bootstrap == nil || own == nil {
		return empty, errors.New("维护前收尾缺少原操作、身份或围栏")
	}
	var job mysqlJob
	if e := mysqlMaintenancePrivateJSON(afs.Jobs, op.JobID+".json", 2<<20, &job); e != nil {
		return empty, e
	}
	if !sameOverwriteOperation(job.Operation, op) || job.Result.RestoreNoWork != nil || job.Result.Backup.ID != "" || job.Result.State != "queued" && job.Result.State != "running" && job.Result.State != "failed" && job.Result.State != core.DatabaseRestoreCleanupPending {
		return empty, errors.New("原准备任务已经交付其他决定，未改写")
	}
	if job.Result.State == core.DatabaseRestoreCleanupPending {
		return publishMySQLRestoreCleanupPendingAt(afs, op)
	}
	if e := fence(ctx); e != nil {
		return empty, e
	}
	r, e := readMySQLMaintenanceAdminAt(afs.Guards, op.JobID)
	if e != nil {
		return empty, e
	}
	if r.Format != 2 || !sameOverwriteOperation(r.Operation, op) {
		return empty, errors.New("原管理员不属于本次准备")
	}
	p, e := readMySQLPreMaintenanceAt(afs, op)
	if errors.Is(e, os.ErrNotExist) {
		if r.Retirement != nil || r.Phase != "prepared" && r.Phase != "creating" && r.Phase != "ready" {
			return empty, errors.New("没有原维护前依据，不能接管已有退役")
		}
		allowed := map[string]bool{op.JobID + ".administrator.json": true}
		inventory, err := mysqlWholePreparationInventory(ctx, fs, op, allowed)
		if err != nil {
			return empty, err
		}
		m, d, err := readMySQLWholeNoWorkOriginalAt(afs, op)
		if err != nil {
			return empty, err
		}
		if _, err = mysqlMaintenanceAdminOriginalSource(ctx, r, bootstrap); err != nil {
			return empty, err
		}
		boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err != nil {
			return empty, err
		}
		p = mysqlWholePreMaintenance{Format: 1, Operation: op, Database: d, Instance: m, AdministratorBinding: r.Binding, PrivateInventorySHA: inventory, BootID: strings.TrimSpace(string(boot)), CreatedAt: core.Now()}
		p.Decision = mysqlMaintenanceAuthorityDecision(mysqlMaintenanceAuthority{Operation: op, Database: d})
		p.Binding = mysqlPreMaintenanceBinding(p)
		if !validMySQLPreMaintenance(p) {
			return empty, errors.New("维护前原始依据不完整")
		}
		if err = fence(ctx); err != nil {
			return empty, err
		}
		current, err := readMySQLMaintenanceAdminAt(afs.Guards, op.JobID)
		if err != nil || !sameJournalValue(r, current) {
			return empty, errors.New("围栏期间原管理员记录变化")
		}
		if again, err := mysqlWholePreparationInventory(ctx, fs, op, allowed); err != nil || again != inventory {
			return empty, errors.New("围栏期间原准备状态变化")
		}
		m2, d2, err := readMySQLWholeNoWorkOriginalAt(afs, op)
		if err != nil || !sameJournalValue(m, m2) || !sameLifecycleDatabase(d, d2) {
			return empty, errors.New("围栏期间原清单变化")
		}
		if err = writeJSON(filepath.Join(afs.Guards, op.JobID+".preparation-closed.json"), p); err != nil {
			return empty, err
		}
	} else if e != nil {
		return empty, e
	}
	if p.AdministratorBinding != r.Binding {
		return empty, errors.New("原维护前管理员身份变化")
	}
	a, e := readMySQLMaintenanceClosedDataAt(afs, op)
	if e != nil {
		return empty, e
	}
	if a.Journal != nil || a.Decision != p.Decision || !sameLifecycleDatabase(a.Database, p.Database) {
		return empty, errors.New("原维护前数据或修订变化")
	}
	if _, e = readMySQLRestoreMaintenanceAt(afs.Guards, op.JobID); !errors.Is(e, os.ErrNotExist) {
		return empty, errors.New("原维护守卫已存在或不明，未删除管理员")
	}
	if r.Retirement != nil && (r.Retirement.Decision != p.Decision || r.Retirement.MaintenanceBinding != "") {
		return empty, errors.New("原退役决定变化")
	}
	// Once dropping/retired is durable, only publish it. No authenticated client
	// or second cleanup attempt is launched here, even after a lost reply.
	if r.Phase == "dropping" || r.Phase == "retired" {
		return publishMySQLRestoreCleanupPendingAt(afs, op)
	}
	archives, e := holdMySQLMaintenanceArchives(ctx, afs.Backups, a)
	if e != nil {
		return empty, e
	}
	defer func() {
		for _, f := range archives {
			f.Close()
		}
	}()
	if e = fence(ctx); e != nil {
		return empty, e
	}
	// A dead OS client/cgroup alone does not prove its server-side CREATE has
	// finished. Even an absent account cannot be retired while an old root SQL
	// statement remains: it could publish the account after an absence check.
	if _, e = mysqlMaintenanceAdminSessions(ctx, r, bootstrap, true); e != nil {
		return empty, e
	}
	retireErr := retireMySQLMaintenanceAdminSourceAt(ctx, afs.Guards, op.JobID, p.Decision, bootstrap, own)
	result, publishErr := publishMySQLRestoreCleanupPendingAt(afs, op)
	return result, errors.Join(retireErr, publishErr)
}
