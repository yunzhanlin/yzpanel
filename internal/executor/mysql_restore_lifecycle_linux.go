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
)

// The actual validated private record is retained independently of the mutable
// running/stopped cleanup record. It binds the selected image to the original
// plan and attempt, and remains available after the private instance is gone.
type mysqlWholeRestoreCandidate struct {
	Format      int                     `json:"format"`
	PlanBinding string                  `json:"plan_binding"`
	Record      mysqlRehearsalRecord    `json:"record"`
	Views       *mysqlWholeRestoreViews `json:"views,omitempty"`
}

type mysqlWholeRestoreLifecycleFS struct {
	Data     mysqlWholeRestoreDataFS
	Registry string
}

func managedMySQLWholeRestoreLifecycleFS() mysqlWholeRestoreLifecycleFS {
	return mysqlWholeRestoreLifecycleFS{Data: mysqlWholeRestoreDataFS{Authority: managedMySQLMaintenanceFS(), Plans: mysqlRestoreRehearsalPlans, Environments: mysqlRestoreEnvironments}, Registry: mysqlRehearsals}
}

func validMySQLWholeRestoreCandidate(c mysqlWholeRestoreCandidate, p mysqlRestoreRehearsalPlan) bool {
	r := c.Record
	return validRestoreRehearsalPlan(p) && core.WholeInstanceDatabaseRestore(p.Operation.Restore) && p.Format == 3 && p.CurrentTargetAuthorization.Mode == mysqlAuthorizationDependencyInventory && validMySQLWholeCandidateViewFormat(c, p) && c.PlanBinding == p.Binding && r.Format == 2 && r.Phase == "validated" && r.AdministratorPhase == "ready" && validMySQLPrivilegeSHA(r.AdministratorIntentSHA256) && validMySQLPrivilegeSHA(r.BinarySHA256) && validMySQLPrivilegeSHA(r.CredentialSHA256) && r.Binding == mysqlRehearsalBinding(p.Request) && reflect.DeepEqual(r.Request, p.Request) && r.Validation != nil && validMySQLRestoreCutover(mysqlOverwriteJournal{Operation: p.Operation, Phase: "prepared", Restore: &mysqlRestoreCutover{Plan: p, Validation: r.Validation, OriginalEventState: "OFF"}})
}

func saveMySQLWholeRestoreCandidateAt(plans, registry string, p mysqlRestoreRehearsalPlan, observed mysqlRehearsalRecord) (string, error) {
	r, e := readMySQLRehearsal(filepath.Join(registry, p.Request.AttemptID), p.Request)
	if e != nil || !reflect.DeepEqual(r, observed) {
		return "", errors.New("原独立候选记录与实际导入结果不一致")
	}
	c := mysqlWholeRestoreCandidate{Format: 1, PlanBinding: p.Binding, Record: r}
	if !validMySQLWholeRestoreCandidate(c, p) {
		return "", errors.New("原独立候选未完整验证，未生成数据切换依据")
	}
	raw, _ := json.Marshal(c)
	old, e := rehearsalPrivateBytes(plans, p.Operation.JobID+".candidate.json", 64<<10)
	if e == nil {
		if string(old) != string(append(raw, '\n')) {
			return "", errors.New("原候选依据已存在且不同，未覆盖或刷新")
		}
		return core.Hash(string(old)), nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	if e = atomicWrite(filepath.Join(plans, p.Operation.JobID+".candidate.json"), append(raw, '\n'), 0600); e != nil {
		return "", e
	}
	return core.Hash(string(append(raw, '\n'))), nil
}

func verifyMySQLWholeRestoreCandidateAt(plans string, j mysqlOverwriteJournal) error {
	if j.Restore == nil || j.Restore.Data == nil {
		return errors.New("原完整数据候选依据缺失")
	}
	if j.Restore.Data.Format == 1 {
		return nil
	} // Historical private data-layer records; never produced by this normal lifecycle.
	_, e := readMySQLWholeRestoreCandidateAt(plans, j)
	return e
}

// Caller owns the instance/runtime/retention locks and the exact ready
// administrator and quiescent source. Only a genuinely absent data journal can
// start the original candidate. Any existing journal reconciles its old phase.
func runMySQLWholeRestoreLifecycleAt(ctx context.Context, fs mysqlWholeRestoreLifecycleFS, op core.DatabaseOperation, client mysqlBackupClient, add func(string)) error {
	if !validDatabaseRestoreOperation(op) || !core.WholeInstanceDatabaseRestore(op.Restore) || client.maintenance == nil {
		return errors.New("完整恢复缺少原确认和维护来源")
	}
	a := fs.Data.Authority
	j, e := readOverwriteJournal(a.Overwrites, op.JobID)
	if e == nil {
		if !sameOverwriteOperation(j.Operation, op) || j.Restore == nil || j.Restore.Data == nil || j.Restore.Data.Format != 2 {
			return errors.New("原正常整实例数据守卫不匹配，未用旧模式替代")
		}
		return recoverMySQLWholeRestoreDataAt(ctx, fs.Data, &j, client)
	}
	if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	p, e := prepareRestoreRehearsalPlanSourceAt(ctx, fs.Data.Plans, a.Backups, fs.Data.Environments, op, op.Restore.CurrentTargetConditions, true, client)
	if e != nil {
		return e
	}
	if p.Format != 3 || p.CurrentTargetAuthorization.Mode != mysqlAuthorizationDependencyInventory {
		return errors.New("原正常整实例恢复没有完整依赖计划")
	}
	if e = verifyRestoreEnvironmentCurrentAt(ctx, fs.Data.Plans, fs.Data.Environments, p, client); e != nil {
		return e
	}
	if add != nil {
		add("原全实例维护和完整依赖计划已核对，开始同版本独立候选验证")
	}
	rec, e := rehearseMySQLRestorePlanWithEnvironmentAt(ctx, fs.Data.Plans, fs.Registry, a.Backups, fs.Data.Environments, p)
	if e != nil {
		return e
	}
	candidate, e := saveMySQLWholeRestoreCandidateViewsAt(ctx, fs, p, rec, client)
	if e != nil {
		return e
	}
	if e = verifyRestoreEnvironmentCurrentAt(ctx, fs.Data.Plans, fs.Data.Environments, p, client); e != nil {
		return e
	}
	envelope, e := readMySQLRestorePrivilegeEnvelopeAt(fs.Data.Plans, op.JobID)
	if e != nil {
		return e
	}
	if envelope.Context.Environment == nil || envelope.Context.Maintenance == nil || !client.maintenance.matches(envelope.Context.Maintenance) {
		return errors.New("原完整候选计划缺少同来源的环境或维护记录")
	}
	g, e := readMySQLRestoreMaintenanceAt(a.Guards, op.JobID)
	if e != nil || g.Phase != "quiescent" {
		return errors.New("候选验证后原全实例静止守卫变化")
	}
	admin, e := readMySQLMaintenanceAdminAt(a.Guards, op.JobID)
	if e != nil || admin.Phase != "ready" || !mysqlMaintenanceAdminMatchesGuard(admin, g) {
		return errors.New("候选验证后原维护管理员归属变化")
	}
	var before mysqlRehearsalValidation
	found := false
	for _, schema := range envelope.Context.Environment.Schemas {
		if schema.Image.Database == op.Database.Name {
			if found {
				return errors.New("原目标图像重复")
			}
			before = schema.Image
			found = true
		}
	}
	if !found {
		return errors.New("原完整计划没有目标图像")
	}
	j = mysqlOverwriteJournal{Operation: op, Phase: "prepared", UpdatedAt: core.Now(), Charset: before.CharacterSet, Collation: before.Collation, Before: mysqlWholeImageFingerprint(before), Restore: &mysqlRestoreCutover{Plan: p, OriginalEventState: g.Original.Events, Validation: rec.Validation, Data: &mysqlWholeRestoreData{Format: 2, ContextBinding: envelope.Context.Binding, AdministratorBinding: admin.Binding, MaintenanceBinding: g.Binding, Before: before, CandidateSHA: candidate}}}
	if e = saveOverwriteJournal(a.Overwrites, j); e != nil {
		return e
	}
	if e = transitionOverwrite(a.Overwrites, &j, "secured"); e != nil {
		return e
	}
	if e = requireMySQLWholeRestoreQuiet(ctx, j, client); e != nil {
		return e
	}
	// Read-lock consistency also covers original non-transactional tables. The
	// dedicated administrator holds the source quiet; no locked-root fallback.
	j.Backup, e = backupMySQLSnapshotWithClientAt(a.Backups, op.Server, *op.PreviousDatabase, core.DatabaseBackup{ID: op.JobID, DatabaseID: op.Database.ID, ServerID: op.Server.ID}, core.MySQLSnapshotReadLock, client)
	if e != nil {
		return e
	}
	if e = saveOverwriteJournal(a.Overwrites, j); e != nil {
		return e
	}
	if e = transitionOverwrite(a.Overwrites, &j, "backup_ready"); e != nil {
		return e
	}
	if add != nil {
		add("原独立候选验证图像及操作前一致性归档已持久绑定，开始数据替换")
	}
	return runMySQLWholeRestoreDataAt(ctx, fs.Data, op, client)
}

func wholeMySQLRestoreClientAt(ctx context.Context, fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation) (mysqlBackupClient, error) {
	r, e := readMySQLMaintenanceAdminAt(fs.Guards, op.JobID)
	if e != nil || !sameOverwriteOperation(r.Operation, op) || r.Phase != "ready" {
		return mysqlBackupClient{}, errors.New("原正常数据恢复没有同任务就绪管理员")
	}
	c, e := mysqlMaintenanceAdminClientAt(ctx, fs.Guards, op.JobID)
	if e != nil {
		return c, e
	}
	return mysqlMaintenanceRestoreClientAt(ctx, fs.Guards, op, c)
}

func wholeMySQLRestoreRecoveryClientAt(ctx context.Context, fs mysqlWholeRestoreDataFS, j mysqlOverwriteJournal) (mysqlBackupClient, error) {
	r, e := readMySQLMaintenanceAdminAt(fs.Authority.Guards, j.Operation.JobID)
	if e != nil || !sameOverwriteOperation(r.Operation, j.Operation) || r.Phase != "ready" {
		return mysqlBackupClient{}, errors.New("原数据恢复没有同任务就绪管理员")
	}
	client, e := mysqlMaintenanceAdminClientAt(ctx, fs.Authority.Guards, j.Operation.JobID)
	if e != nil {
		return client, e
	}
	scope, e := bindMySQLRollbackViewsAt(ctx, fs, j)
	if e != nil {
		return mysqlBackupClient{}, e
	}
	return mysqlMaintenanceRestoreClientUsing(ctx, fs.Authority.Guards, j.Operation, client, scope)
}

// Reconciliation cannot create an administrator/candidate or replay a selected
// archive. It only resolves the persisted old data phase under the same owner.
func reconcileMySQLWholeRestoreDataAt(ctx context.Context, fs mysqlWholeRestoreLifecycleFS, op core.DatabaseOperation) error {
	j, e := readOverwriteJournal(fs.Data.Authority.Overwrites, op.JobID)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	} // The encompassing original-preserved finalizer still verifies absence and revision.
	if e != nil {
		return e
	}
	if !sameOverwriteOperation(j.Operation, op) || j.Restore == nil || j.Restore.Data == nil || j.Restore.Data.Format != 2 {
		return errors.New("原正常数据恢复守卫缺失完整候选绑定")
	}
	if overwriteRecoveryAction(j.Phase) == "none" {
		return recoverMySQLWholeRestoreDataAt(ctx, fs.Data, &j, mysqlBackupClient{})
	}
	c, e := wholeMySQLRestoreRecoveryClientAt(ctx, fs.Data, j)
	if e != nil {
		return e
	}
	return recoverMySQLWholeRestoreDataAt(ctx, fs.Data, &j, c)
}

func runManagedMySQLWholeRestore(ctx context.Context, op core.DatabaseOperation, add func(string)) (core.DatabaseBackup, string, error) {
	fs := managedMySQLWholeRestoreLifecycleFS()
	a := fs.Data.Authority
	for _, dir := range []string{a.Overwrites, fs.Data.Plans, fs.Data.Environments} {
		if e := ensureMySQLMaintenanceManagedDirectoryAt(dir); e != nil {
			return core.DatabaseBackup{}, "needs_attention", e
		}
	}
	// Existing data always goes straight to reconciliation, including an imported
	// revision whose publication happened before the canonical worker died.
	if j, e := readOverwriteJournal(a.Overwrites, op.JobID); e == nil {
		if e = reconcileMySQLWholeRestoreDataAt(ctx, fs, op); e != nil {
			return j.Backup, "needs_attention", e
		}
		j, e = readOverwriteJournal(a.Overwrites, op.JobID)
		if e != nil {
			return core.DatabaseBackup{}, "needs_attention", e
		}
		return overwriteFinal(j)
	} else if !errors.Is(e, os.ErrNotExist) {
		return core.DatabaseBackup{}, "needs_attention", e
	}
	consent := mysqlRestoreMaintenanceConsent{Format: 1, JobID: op.JobID, AttemptID: core.ID(), ServerID: op.Server.ID, DisconnectClients: true, LockAccounts: true, PauseEvents: true}
	old, e := readMySQLMaintenanceAdminAt(a.Guards, op.JobID)
	if e == nil {
		consent = old.Consent
	} else if !errors.Is(e, os.ErrNotExist) {
		return core.DatabaseBackup{}, "needs_attention", e
	}
	r, e := prepareManagedMySQLMaintenanceAdminAt(ctx, a.Guards, op, consent)
	if e != nil {
		return core.DatabaseBackup{}, "needs_attention", e
	}
	bootstrap := mysqlMaintenanceManagedBootstrapQuery(r)
	if e = ensureMySQLMaintenanceAdminAt(ctx, a.Guards, op.JobID, bootstrap); e != nil {
		return core.DatabaseBackup{}, "needs_attention", e
	}
	if _, e = prepareMySQLRestoreMaintenanceWithAdminAt(ctx, a.Guards, op.JobID); e != nil {
		return core.DatabaseBackup{}, "needs_attention", e
	}
	own := func(c context.Context, sql string) (string, error) {
		return mysqlMaintenanceAdminQueryAt(c, a.Guards, op.JobID, sql)
	}
	if e = enterMySQLRestoreMaintenanceAt(ctx, a.Guards, op.JobID, own); e != nil {
		return core.DatabaseBackup{}, "needs_attention", e
	}
	client, e := wholeMySQLRestoreClientAt(ctx, a, op)
	if e != nil {
		return core.DatabaseBackup{}, "needs_attention", e
	}
	if e = runMySQLWholeRestoreLifecycleAt(ctx, fs, op, client, add); e != nil {
		return core.DatabaseBackup{}, "needs_attention", e
	}
	j, e := readOverwriteJournal(a.Overwrites, op.JobID)
	if e != nil {
		return core.DatabaseBackup{}, "needs_attention", e
	}
	return overwriteFinal(j)
}

// Stop the original candidate before releasing the global one-candidate slot.
// Deletion is delegated to its independently bound cleanup worker; access/data
// recovery never waits for that worker to traverse the tree.
func finishManagedMySQLWholeRestoreCandidate(ctx context.Context, op core.DatabaseOperation) error {
	p, e := readRestoreRehearsalPlanAt(mysqlRestoreRehearsalPlans, op.JobID)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if !sameOverwriteOperation(p.Operation, op) {
		return errors.New("原候选清理计划不属于本任务")
	}
	dir := filepath.Join(mysqlRehearsals, p.Request.AttemptID)
	if _, e = readMySQLRehearsal(dir, p.Request); e != nil {
		if errors.Is(e, os.ErrNotExist) {
			if _, se := os.Lstat(dir); errors.Is(se, os.ErrNotExist) {
				return nil
			}
		}
		return e
	}
	if e = stopMySQLRehearsalAt(ctx, mysqlRehearsals, p.Request); e != nil {
		return e
	}
	_, e = StartMySQLRehearsalCleanup(ctx, p.Request.AttemptID, false)
	return e
}
