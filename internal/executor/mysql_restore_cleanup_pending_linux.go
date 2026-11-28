//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"time"
)

type mysqlRestoreCleanupPending struct {
	Format               int                      `json:"format"`
	Operation            core.DatabaseOperation   `json:"operation"`
	Decision             mysqlMaintenanceDecision `json:"decision"`
	Database             core.Database            `json:"database"`
	Before               core.DatabaseBackup      `json:"before_backup"`
	AdministratorBinding string                   `json:"administrator_binding"`
	MaintenanceBinding   string                   `json:"maintenance_binding"`
	MaintenanceState     string                   `json:"maintenance_state,omitempty"`
	PreparationBinding   string                   `json:"preparation_binding,omitempty"`
	RetirementSHA        string                   `json:"retirement_SHA256"`
	CreatedAt            string                   `json:"created_at"`
	Binding              string                   `json:"binding"`
}

func mysqlRestoreCleanupPendingBinding(p mysqlRestoreCleanupPending) string {
	p.Binding = ""
	raw, _ := json.Marshal(p)
	return core.Hash(string(raw))
}

func validMySQLRestoreCleanupPending(p mysqlRestoreCleanupPending) bool {
	if !validDatabaseRestoreOperation(p.Operation) || !core.WholeInstanceDatabaseRestore(p.Operation.Restore) || p.Binding != mysqlRestoreCleanupPendingBinding(p) || !validMySQLPrivilegeSHA(p.AdministratorBinding) || !validMySQLPrivilegeSHA(p.RetirementSHA) || !validMySQLPrivilegeSHA(p.Decision.ImageSHA) {
		return false
	}
	if p.Format == 1 {
		if !validMySQLPrivilegeSHA(p.MaintenanceBinding) || p.MaintenanceState != "" || p.PreparationBinding != "" {
			return false
		}
	} else if p.Format != 2 || p.MaintenanceBinding != "" || p.MaintenanceState != "not_started" || !validMySQLPrivilegeSHA(p.PreparationBinding) || p.Decision.Outcome != "original_preserved" || !core.SameDatabaseBackup(p.Before, core.DatabaseBackup{}) {
		return false
	}
	db := *p.Operation.PreviousDatabase
	if p.Decision.Outcome == "committed" {
		db = p.Operation.Database
	} else if p.Decision.Outcome != "original_restored" && p.Decision.Outcome != "original_preserved" {
		return false
	}
	if !sameLifecycleDatabase(db, p.Database) || p.Decision.Revision != db.Revision {
		return false
	}
	if p.Before.ID != "" {
		b := p.Before
		if b.ID != p.Operation.JobID || b.ServerID != db.ServerID || b.DatabaseID != db.ID || b.Version != p.Operation.Backup.Version || !validBackupIdentity(b) {
			return false
		}
	} else if p.Decision.Outcome != "original_preserved" {
		return false
	}
	_, e := time.Parse(time.RFC3339, p.CreatedAt)
	raw, _ := json.Marshal(p)
	return e == nil && len(raw) <= 128<<10
}

func readMySQLRestoreCleanupPendingAt(base, id string) (mysqlRestoreCleanupPending, error) {
	var p mysqlRestoreCleanupPending
	if !core.ValidID(id) {
		return p, errors.New("原清理结案任务ID无效")
	}
	raw, e := rehearsalPrivateBytes(base, id+".cleanup-pending.json", 128<<10)
	if e != nil {
		return p, e
	}
	if decodeNginxGuardObject(raw, &p) != nil || !validMySQLRestoreCleanupPending(p) || p.Operation.JobID != id {
		return p, errors.New("原数据/访问结案回执不完整或绑定变化")
	}
	return p, nil
}

// No SQL, new data fingerprint, revision write or credential reopening here.
// The durable original journal and released ownership guard decide which image
// was already delivered; later application writes must never be overwritten.
func readMySQLMaintenanceClosedDataAt(fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation) (mysqlMaintenanceAuthority, error) {
	a := mysqlMaintenanceAuthority{Operation: op}
	if !validDatabaseRestoreOperation(op) {
		return a, errors.New("原恢复操作无效")
	}
	if e := mysqlMaintenancePrivateJSON(filepath.Join(fs.Config, op.Server.ID), "instance.json", 64<<10, &a.Instance); e != nil {
		return a, e
	}
	if !sameMySQLMaintenanceManagedServer(a.Instance, op.Server) {
		return a, errors.New("原实例清单变化")
	}
	if e := mysqlMaintenancePrivateJSON(filepath.Join(fs.Config, op.Server.ID, "databases"), op.Database.ID+".json", 64<<10, &a.Database); e != nil {
		return a, e
	}
	a.Database = normalizeLifecycleDatabase(a.Database)
	j, e := readOverwriteJournal(fs.Overwrites, op.JobID)
	if e == nil {
		if !sameOverwriteOperation(j.Operation, op) || j.Restore == nil || overwriteRecoveryAction(j.Phase) != "none" {
			return a, errors.New("原数据守卫没有结案")
		}
		if core.WholeInstanceDatabaseRestore(op.Restore) && (j.Restore.Plan.Format != 3 || j.Restore.Plan.CurrentTargetAuthorization == nil || j.Restore.Plan.CurrentTargetAuthorization.Mode != mysqlAuthorizationDependencyInventory) {
			return a, errors.New("整实例原数据守卫缺少完整依赖计划")
		}
		want := *op.PreviousDatabase
		if j.Phase == "completed" {
			want = op.Database
		}
		if !sameLifecycleDatabase(a.Database, want) {
			return a, errors.New("原数据决定对应的数据库修订变化")
		}
		a.Journal, a.JobBackup = &j, j.Backup
	} else if !errors.Is(e, os.ErrNotExist) {
		return a, e
	} else if !sameLifecycleDatabase(a.Database, *op.PreviousDatabase) {
		return a, errors.New("没有原数据守卫，不能猜测新提交")
	}
	a.Decision = mysqlMaintenanceAuthorityDecision(a)
	return a, nil
}

func verifyMySQLRestoreCleanupPendingAt(fs mysqlMaintenanceAuthorityFS, p mysqlRestoreCleanupPending) (mysqlMaintenanceAuthority, error) {
	a, e := readMySQLMaintenanceClosedDataAt(fs, p.Operation)
	if e != nil {
		return a, e
	}
	if a.Decision != p.Decision || !sameLifecycleDatabase(a.Database, p.Database) || !core.SameDatabaseBackup(a.JobBackup, p.Before) {
		return a, errors.New("原清理结案的数据、修订或操作前归档变化")
	}
	r, e := readMySQLMaintenanceAdminAt(fs.Guards, p.Operation.JobID)
	if e != nil {
		return a, e
	}
	if p.Format == 2 {
		if a.Journal != nil {
			return a, errors.New("原维护前结案不能带数据守卫")
		}
		return a, verifyMySQLPreMaintenanceRetirementAt(fs, p, r)
	}
	g, e := readMySQLRestoreMaintenanceAt(fs.Guards, p.Operation.JobID)
	if e != nil {
		return a, e
	}
	if a.Journal != nil && a.Journal.Restore.Data != nil && (a.Journal.Restore.Data.AdministratorBinding != r.Binding || a.Journal.Restore.Data.MaintenanceBinding != g.Binding) {
		return a, errors.New("原完整数据决定与管理员或访问守卫绑定不同")
	}
	if r.Format != 2 || r.Phase != "dropping" && r.Phase != "retired" || r.Binding != p.AdministratorBinding || g.Binding != p.MaintenanceBinding || !mysqlMaintenanceAdminMatchesGuard(r, g) || g.Phase != "released" || g.Decision == nil || *g.Decision != p.Decision || r.Retirement == nil || r.Retirement.Decision != p.Decision || r.Retirement.MaintenanceBinding != g.Binding || mysqlMaintenanceWorkRetirementSHA(r) != p.RetirementSHA {
		return a, errors.New("原访问尚未释放或管理员退役决定变化")
	}
	return a, nil
}

func mysqlRestoreCleanupReport(p mysqlRestoreCleanupPending, state, worker string) core.DatabaseResult {
	c := &core.DatabaseRestoreCleanup{Format: p.Format, JobID: p.Operation.JobID, ReceiptBinding: p.Binding, DataBinding: p.Decision.ImageSHA, AdministratorBinding: p.AdministratorBinding, MaintenanceBinding: p.MaintenanceBinding, MaintenanceState: p.MaintenanceState, PreparationBinding: p.PreparationBinding, Outcome: p.Decision.Outcome, Revision: p.Decision.Revision, State: state, WorkerState: worker}
	r := core.DatabaseResult{RestoreCleanup: c, State: core.DatabaseRestoreCleanupPending, DatabaseStatus: core.DatabaseRestoreCleanupPending, Backup: p.Before, Error: "原数据与访问已恢复，管理员清理仍待确认"}
	if state == "completed" {
		r.DatabaseStatus = "ready"
		r.State = "failed"
		r.Error = "原备份恢复未交付，操作前数据和访问已恢复，管理员已安全清理"
		if p.Decision.Outcome == "committed" {
			r.State, r.Error = "succeeded", ""
		}
	}
	return r
}

// Caller owns the original instance/runtime/retention locks. Publish the data
// and access decision first, then the outer cleanup_pending result. A death
// between the two is recoverable by observing the same immutable receipt.
func publishMySQLRestoreCleanupPendingAt(fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation) (core.DatabaseResult, error) {
	var empty core.DatabaseResult
	if !core.WholeInstanceDatabaseRestore(op.Restore) {
		return empty, errors.New("旧确认不能转换为整实例清理结果")
	}
	var job mysqlJob
	if e := mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &job); e != nil {
		return empty, e
	}
	if !sameOverwriteOperation(job.Operation, op) {
		return empty, errors.New("原任务载荷变化")
	}
	p, e := readMySQLRestoreCleanupPendingAt(fs.Guards, op.JobID)
	if errors.Is(e, os.ErrNotExist) {
		if job.Result.State != "running" && job.Result.State != "queued" && job.Result.State != "failed" {
			return empty, errors.New("没有可结案的原恢复任务")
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
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return empty, e
		}
		p = mysqlRestoreCleanupPending{Format: 1, Operation: op, Decision: a.Decision, Database: a.Database, Before: a.JobBackup, AdministratorBinding: r.Binding, MaintenanceBinding: g.Binding, RetirementSHA: mysqlMaintenanceWorkRetirementSHA(r), CreatedAt: core.Now()}
		if errors.Is(e, os.ErrNotExist) {
			proof, err := readMySQLPreMaintenanceAt(fs, op)
			if err != nil {
				return empty, err
			}
			p.Format, p.MaintenanceState, p.PreparationBinding = 2, "not_started", proof.Binding
		}
		p.Binding = mysqlRestoreCleanupPendingBinding(p)
		if !validMySQLRestoreCleanupPending(p) {
			return empty, errors.New("原清理结案意图无效")
		}
		if _, e = verifyMySQLRestoreCleanupPendingAt(fs, p); e != nil {
			return empty, e
		}
		if e = writeJSON(filepath.Join(fs.Guards, op.JobID+".cleanup-pending.json"), p); e != nil {
			return empty, e
		}
	} else if e != nil {
		return empty, e
	}
	if !sameOverwriteOperation(p.Operation, op) {
		return empty, errors.New("原结案回执操作变化")
	}
	if _, e = verifyMySQLRestoreCleanupPendingAt(fs, p); e != nil {
		return empty, e
	}
	result := mysqlRestoreCleanupReport(p, "pending", "not_dispatched")
	result.Steps = job.Result.Steps
	if e = core.ValidateDatabaseRestoreCleanup(op, result); e != nil {
		return empty, e
	}
	if job.Result.State == core.DatabaseRestoreCleanupPending {
		if !reflect.DeepEqual(job.Result, result) {
			return empty, errors.New("原清理中结果变化，未覆盖")
		}
		return job.Result, nil
	}
	if job.Result.State != "running" && job.Result.State != "queued" && job.Result.State != "failed" {
		return empty, errors.New("原外层任务已结案，未重写")
	}
	job.Result = result
	if e = writeJSON(filepath.Join(fs.Jobs, op.JobID+".json"), job); e != nil {
		return empty, e
	}
	return result, nil
}

func readMySQLMaintenancePendingAuthorityAt(fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation, job mysqlJob) (mysqlMaintenanceAuthority, error) {
	var a mysqlMaintenanceAuthority
	if !sameOverwriteOperation(job.Operation, op) || core.ValidateDatabaseRestoreCleanup(op, job.Result) != nil || job.Result.RestoreCleanup.State != "pending" {
		return a, errors.New("原清理中结果缺少整实例结案绑定")
	}
	p, e := readMySQLRestoreCleanupPendingAt(fs.Guards, op.JobID)
	if e != nil {
		return a, e
	}
	expected := mysqlRestoreCleanupReport(p, "pending", "not_dispatched")
	if !core.SameDatabaseRestoreCleanup(*expected.RestoreCleanup, *job.Result.RestoreCleanup) || !core.SameDatabaseBackup(job.Result.Backup, p.Before) {
		return a, errors.New("原外层任务与数据/访问结案回执不一致")
	}
	a, e = verifyMySQLRestoreCleanupPendingAt(fs, p)
	if e != nil {
		return a, e
	}
	a.JobState, a.JobStatus, a.CleanupBinding = job.Result.State, job.Result.DatabaseStatus, p.Binding
	body := a
	body.Binding = ""
	raw, _ := json.Marshal(body)
	a.Binding = core.Hash(string(raw))
	return a, nil
}

func observeMySQLRestoreCleanupResultAt(ctx context.Context, fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation) (core.DatabaseResult, error) {
	var empty core.DatabaseResult
	var job mysqlJob
	if e := mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &job); e != nil {
		return empty, e
	}
	if result, closed, e := observeMySQLWholeRestoreRetiredHistoryAt(ctx, fs, op, job); e != nil || closed {
		return result, e
	}
	if _, e := readMySQLMaintenancePendingAuthorityAt(fs, op, job); e != nil {
		return empty, e
	}
	p, e := readMySQLRestoreCleanupPendingAt(fs.Guards, op.JobID)
	if e != nil {
		return empty, e
	}
	status, e := inspectMySQLMaintenanceWorkerAt(ctx, fs.Guards, op.JobID)
	if e != nil {
		return empty, e
	}
	state := "pending"
	if status.State == "completed" && status.Retired {
		if e = fenceMySQLMaintenanceDispatch(ctx, op.JobID); e != nil {
			return empty, e
		}
		state = "completed"
	}
	result := mysqlRestoreCleanupReport(p, state, status.State)
	result.Steps = job.Result.Steps
	if e = core.ValidateDatabaseRestoreCleanup(op, result); e != nil {
		return empty, e
	}
	return result, nil
}
