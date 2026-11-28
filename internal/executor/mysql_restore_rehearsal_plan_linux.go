//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"time"
)

const mysqlRestoreRehearsalPlans = "/var/lib/panel-executor/mysql-restore-plans"

type mysqlRestoreRehearsalPlan struct {
	Format                     int                        `json:"format"`
	Operation                  core.DatabaseOperation     `json:"operation"`
	Request                    mysqlRehearsalRequest      `json:"request"`
	ConfirmedCurrentTarget     bool                       `json:"confirmed_current_target_conditions"`
	CreatedAt                  string                     `json:"created_at"`
	Binding                    string                     `json:"binding"`
	CurrentTargetAuthorization *mysqlRestoreAuthorization `json:"current_target_authorization,omitempty"`
}

func restoreRehearsalPlanBinding(p mysqlRestoreRehearsalPlan) string {
	p.Binding = ""
	raw, _ := json.Marshal(p)
	return core.Hash(string(raw))
}
func validRestoreRehearsalPlan(p mysqlRestoreRehearsalPlan) bool {
	op := p.Operation
	req := p.Request
	raw, err := json.Marshal(p)
	if err != nil || len(raw) > 48<<10 || p.Format != 1 && p.Format != 2 && p.Format != 3 || op.Action != "restore_database" || !core.ValidID(op.JobID) || op.Import != nil || op.Account != nil || op.PreviousAccount != nil || op.BackupConsistency != "" || op.SourceMariaDB != nil || op.TargetServer != (core.DatabaseServer{}) || op.TargetDatabase != (core.Database{}) || req.JobID != op.JobID || req.Server != op.Server || req.Database != op.Database || !core.SameDatabaseBackup(req.Backup, op.Backup) || mysqlRehearsalContract(req) != nil || p.Binding != restoreRehearsalPlanBinding(p) {
		return false
	}
	if p.Format == 1 && p.CurrentTargetAuthorization != nil || p.Format >= 2 && !validMySQLRestoreAuthorization(req, p.CurrentTargetAuthorization) || p.Format < 3 && req.Privileges != nil || p.Format == 3 && !validMySQLRehearsalPrivilegeReference(req.Privileges) {
		return false
	}
	if p.CurrentTargetAuthorization != nil && p.CurrentTargetAuthorization.Mode == mysqlAuthorizationDependencyInventory && p.Format != 3 {
		return false
	}
	if _, e := time.Parse(time.RFC3339, p.CreatedAt); e != nil {
		return false
	}
	unknown := op.Backup.Provenance == nil || op.Backup.Provenance.StoredObjectsJSON == ""
	return unknown == p.ConfirmedCurrentTarget && unknown == (req.Legacy != nil)
}
func readRestoreRehearsalPlanAt(base, id string) (mysqlRestoreRehearsalPlan, error) {
	var p mysqlRestoreRehearsalPlan
	if !core.ValidID(id) {
		return p, errors.New("恢复计划任务身份无效")
	}
	raw, e := rehearsalPrivateBytes(base, id+".json", 48<<10)
	if e != nil {
		return p, e
	}
	if decodeNginxGuardObject(raw, &p) != nil || !validRestoreRehearsalPlan(p) || p.Operation.JobID != id {
		return p, errors.New("恢复演练计划归属、条件或摘要无效")
	}
	return p, nil
}

// Observation reuses the original plan; cutover must additionally recheck these
// current-target assumptions under its instance/maintenance guard. This function
// does not refresh the plan or authorize a SQL mutation on its own.
func verifyRestoreRehearsalCurrentTarget(ctx context.Context, p mysqlRestoreRehearsalPlan) error {
	if !validRestoreRehearsalPlan(p) {
		return errors.New("原恢复演练计划无效，未核对切换条件")
	}
	want := p.Request.Legacy
	if err := verifyRestoreEnvironmentCurrent(ctx, p); err != nil {
		return err
	}
	if want == nil {
		if err := validateMySQLRestoreDefinerRequirements(ctx, p.Operation.Server, p.Operation.Backup); err != nil {
			return err
		}
		return verifyMySQLRestoreAuthorization(ctx, p)
	}
	actual, err := captureMySQLRehearsalLegacy(ctx, p.Operation.Server, p.Operation.Database, p.Operation.Backup)
	if err != nil {
		return err
	}
	old := *want
	old.ObservedAt = actual.ObservedAt // Time is observation evidence, not a condition.
	a, _ := json.Marshal(old)
	b, _ := json.Marshal(actual)
	if string(a) != string(b) {
		return errors.New("原确认的目标版本、默认字符集、SQL 模式或账号名称清单已变化；未覆盖数据库，请重新核对并创建明确的新恢复任务")
	}
	return verifyMySQLRestoreAuthorization(ctx, p)
}

// Future normal-job orchestration owns the instance lock. This preparation is
// read-only on SQL: it neither starts a rehearsal nor performs a data cutover.
func prepareRestoreRehearsalPlanAt(ctx context.Context, base, backups string, op core.DatabaseOperation, confirmedCurrent bool) (mysqlRestoreRehearsalPlan, error) {
	return prepareRestoreRehearsalPlanModeAt(ctx, base, backups, op, confirmedCurrent, false)
}

// Private integration seam. Normal dispatch remains on Format2 until the full
// application/recovery protocol (including builtin principals) is accepted.
func prepareRestoreRehearsalPlanWithPrivilegesAt(ctx context.Context, base, backups string, op core.DatabaseOperation, confirmed bool) (mysqlRestoreRehearsalPlan, error) {
	return prepareRestoreRehearsalPlanModeAt(ctx, base, backups, op, confirmed, true)
}

func prepareRestoreRehearsalPlanModeAt(ctx context.Context, base, backups string, op core.DatabaseOperation, confirmedCurrent, privileges bool) (mysqlRestoreRehearsalPlan, error) {
	return prepareRestoreRehearsalPlanSourceAt(ctx, base, backups, "", op, confirmedCurrent, privileges, managedMySQLBackupClient(ctx, op.Server))
}

func prepareRestoreRehearsalPlanSourceAt(ctx context.Context, base, backups, environments string, op core.DatabaseOperation, confirmedCurrent, privileges bool, client mysqlBackupClient) (mysqlRestoreRehearsalPlan, error) {
	var empty mysqlRestoreRehearsalPlan
	if client.maintenance != nil && client.maintenance.rollback != nil {
		return empty, errors.New("回滚专用客户端不能准备或补采恢复计划")
	}
	if client.maintenance != nil && (!privileges || environments == "") {
		return empty, errors.New("原维护投影只允许完整依赖权限及环境计划")
	}
	if op.Action != "restore_database" || !core.ValidID(op.JobID) || !core.ValidDatabaseServer(op.Server) || !core.ValidID(op.Database.ID) || op.Database.ServerID != op.Server.ID || !core.ValidDatabaseName(op.Database.Name) {
		return empty, errors.New("恢复演练计划目标无效")
	}
	root, e := mysqlRehearsalRoot(base)
	if e != nil {
		return empty, e
	}
	root.Close()
	lock, e := lockMySQLRehearsalAdmission(base, true)
	if e != nil {
		return empty, e
	}
	defer lock.Close()
	old, e := readRestoreRehearsalPlanAt(base, op.JobID)
	if e == nil {
		if !sameOverwriteOperation(old.Operation, op) || old.ConfirmedCurrentTarget != confirmedCurrent {
			return empty, errors.New("原恢复任务或当前条件确认已改变")
		}
		if old.Format == 3 {
			envelope, e := readMySQLRestorePrivilegeEnvelopeAt(base, op.JobID)
			if e != nil || envelope.Plan.Binding != old.Binding {
				return empty, errors.New("原恢复计划的完整权限文件缺失或变化，未重新采集")
			}
			if e = verifyRestoreEnvironmentPublicationAt(environments, old, envelope.Context); e != nil {
				return empty, e
			}
		}
		return old, nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return empty, e
	}
	// A completed first rename may precede the small plan's publication. Reuse
	// the exact original attempt/context rather than starting from current grants.
	envelope, priorErr := readMySQLRestorePrivilegeEnvelopeAt(base, op.JobID)
	if priorErr == nil {
		if !sameOverwriteOperation(envelope.Plan.Operation, op) || envelope.Plan.ConfirmedCurrentTarget != confirmedCurrent {
			return empty, errors.New("原完整权限计划身份改变")
		}
		if e = verifyRestoreEnvironmentPublicationAt(environments, envelope.Plan, envelope.Context); e != nil {
			return empty, e
		}
		if e = writeJSON(filepath.Join(base, op.JobID+".json"), envelope.Plan); e != nil {
			return empty, e
		}
		return envelope.Plan, nil
	}
	if !errors.Is(priorErr, os.ErrNotExist) {
		return empty, priorErr
	}
	if _, intentErr := readMySQLRestorePreparationAt(base, op.JobID); intentErr == nil {
		return empty, errors.New("原环境采集已开始但完整权限计划未发布；没有重采、换attempt或回退旧计划")
	} else if !errors.Is(intentErr, os.ErrNotExist) {
		return empty, intentErr
	}
	file, actual, e := openVerifiedBackup(ctx, backups, op.Backup)
	if e != nil {
		return empty, e
	}
	file.Close()
	if !core.SameDatabaseBackup(actual, op.Backup) {
		return empty, errors.New("恢复原归档发生变化")
	}
	unknown := actual.Provenance == nil || actual.Provenance.StoredObjectsJSON == ""
	if unknown != confirmedCurrent {
		return empty, errors.New("未知来源须明确确认使用当前目标条件；已知来源不能替换为当前条件")
	}
	p := mysqlRestoreRehearsalPlan{Format: 2, Operation: op, Request: mysqlRehearsalRequest{JobID: op.JobID, AttemptID: core.ID(), Server: op.Server, Database: op.Database, Backup: actual}, ConfirmedCurrentTarget: confirmedCurrent, CreatedAt: core.Now()}
	if confirmedCurrent {
		p.Request.Legacy, e = captureMySQLRehearsalLegacyWithClient(ctx, op.Server, op.Database, actual, client)
		if e != nil {
			return empty, e
		}
	}
	var execution mysqlRehearsalPrivilegeContext
	if privileges {
		if environments != "" {
			intent := mysqlRestorePreparation{Format: 1, Operation: op, Request: p.Request, ConfirmedCurrentTarget: confirmedCurrent, CreatedAt: p.CreatedAt, Phase: "capturing"}
			intent.Binding = mysqlRestorePreparationBinding(intent)
			if !validMySQLRestorePreparation(intent) {
				return empty, errors.New("原环境采集意图无效，未开始")
			}
			if e = writeJSON(filepath.Join(base, op.JobID+".capture-intent.json"), intent); e != nil {
				return empty, e
			}
			execution, e = captureMySQLRestoreEnvironmentContextAt(ctx, environments, p.Request, client)
		} else {
			execution, e = captureMySQLRehearsalPrivileges(p.Request, client.query)
		}
		if e != nil {
			return empty, e
		}
		p.Request.Privileges, e = mysqlRehearsalPrivilegeReferenceFor(p.Request, execution)
		p.Format, p.CurrentTargetAuthorization = 3, execution.SourceAuthorization
	} else {
		p.CurrentTargetAuthorization, e = captureMySQLRestoreAuthorization(p.Request, client.query)
	}
	if e != nil {
		return empty, e
	}
	p.Binding = restoreRehearsalPlanBinding(p)
	if !validRestoreRehearsalPlan(p) {
		return empty, errors.New("恢复演练计划条件无效，未保存")
	}
	if privileges {
		raw, err := json.Marshal(mysqlRestorePrivilegeEnvelope{Format: 1, Plan: p, Context: execution})
		if err != nil || len(raw)+1 > mysqlPrivilegeEnvelopeLimit {
			return empty, errors.New("原完整权限计划文件超限，未发布")
		}
		if e = atomicWrite(filepath.Join(base, op.JobID+".privileges.json"), append(raw, '\n'), 0600); e != nil {
			return empty, e
		}
	}
	if e = writeJSON(filepath.Join(base, op.JobID+".json"), p); e != nil {
		return empty, e
	}
	return p, nil
}
