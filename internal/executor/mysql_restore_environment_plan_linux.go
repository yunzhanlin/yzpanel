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

type mysqlRestorePreparation struct {
	Format                 int                    `json:"format"`
	Operation              core.DatabaseOperation `json:"operation"`
	Request                mysqlRehearsalRequest  `json:"request"`
	ConfirmedCurrentTarget bool                   `json:"confirmed_current_target_conditions"`
	CreatedAt              string                 `json:"created_at"`
	Phase                  string                 `json:"phase"`
	Binding                string                 `json:"binding"`
}

func mysqlRestorePreparationBinding(p mysqlRestorePreparation) string {
	p.Binding = ""
	raw, _ := json.Marshal(p)
	return core.Hash(string(raw))
}
func validMySQLRestorePreparation(p mysqlRestorePreparation) bool {
	op, req := p.Operation, p.Request
	if p.Format != 1 || p.Phase != "capturing" || !validDatabaseRestoreOperation(op) || req.Privileges != nil || req.JobID != op.JobID || req.Server != op.Server || req.Database != op.Database || !core.SameDatabaseBackup(req.Backup, op.Backup) || mysqlRehearsalContract(req) != nil || p.Binding != mysqlRestorePreparationBinding(p) {
		return false
	}
	if _, e := time.Parse(time.RFC3339, p.CreatedAt); e != nil {
		return false
	}
	unknown := op.Backup.Provenance == nil || op.Backup.Provenance.StoredObjectsJSON == ""
	raw, _ := json.Marshal(p)
	return unknown == p.ConfirmedCurrentTarget && unknown == (req.Legacy != nil) && len(raw) <= 48<<10
}
func readMySQLRestorePreparationAt(base, id string) (mysqlRestorePreparation, error) {
	var p mysqlRestorePreparation
	if !core.ValidID(id) {
		return p, errors.New("原采集任务身份无效")
	}
	raw, e := rehearsalPrivateBytes(base, id+".capture-intent.json", 48<<10)
	if e != nil {
		return p, e
	}
	if decodeNginxGuardObject(raw, &p) != nil || !validMySQLRestorePreparation(p) || p.Operation.JobID != id {
		return p, errors.New("原环境采集意图损坏或身份变化")
	}
	return p, nil
}

// The normal default remains Format2. This is the full plan producer used once
// the encompassing maintenance/recovery protocol is accepted.
func prepareRestoreRehearsalPlanWithEnvironmentAt(ctx context.Context, base, backups string, op core.DatabaseOperation, confirmed bool) (mysqlRestoreRehearsalPlan, error) {
	return prepareRestoreRehearsalPlanSourceAt(ctx, base, backups, mysqlRestoreEnvironments, op, confirmed, true, managedMySQLBackupClient(ctx, op.Server))
}

func captureMySQLRestoreEnvironmentContextAt(ctx context.Context, base string, in mysqlRehearsalRequest, client mysqlBackupClient) (mysqlRehearsalPrivilegeContext, error) {
	var original mysqlRehearsalPrivilegeContext
	observations := 0
	environment, err := captureMySQLEnvironmentObservedAt(ctx, base, in, client, func() error {
		if client.maintenance != nil {
			if e := client.maintenance.fence(ctx); e != nil {
				return e
			}
		}
		actual, e := observeMySQLRehearsalPrivilegesProjected(in, client.query, true, client.maintenance)
		if e != nil {
			return e
		}
		if client.maintenance != nil {
			if e := client.maintenance.fence(ctx); e != nil {
				return e
			}
		}
		if observations == 0 {
			original = actual
		} else if !reflect.DeepEqual(original, actual) {
			return errors.New("全局读锁窗口内完整依赖授权发生变化，未发布计划")
		}
		observations++
		return nil
	})
	if err != nil {
		return original, err
	}
	if observations != 2 {
		return original, errors.New("环境已存在但原完整权限观察未绑定，未重新采集")
	}
	original.SourceAuthorization.ObservedAt = core.Now()
	original.Environment = &environment
	original.Binding = mysqlRehearsalPrivilegeBinding(original)
	return original, validateMySQLRehearsalPrivileges(in, original)
}

func verifyRestoreEnvironmentPublicationAt(base string, p mysqlRestoreRehearsalPlan, c mysqlRehearsalPrivilegeContext) error {
	if c.Environment == nil {
		return nil
	}
	if base == "" {
		base = mysqlRestoreEnvironments
	}
	e, err := readMySQLEnvironmentAt(base, p.Request)
	if err != nil || e.Binding != c.Environment.Binding {
		return errors.New("原计划依赖环境未完整发布或已变化，未重建")
	}
	f, err := openMySQLEnvironmentSQL(base, p.Request, e)
	if err == nil {
		f.Close()
	}
	return err
}

// Read-only current-condition verification. Snapshot SQL and observation times
// are never rewritten. Caller must still own the normal instance/maintenance
// guard; this check alone does not authorize a replacement.
func verifyRestoreEnvironmentCurrentAt(ctx context.Context, plans, environments string, p mysqlRestoreRehearsalPlan, client mysqlBackupClient) error {
	if p.Format != 3 {
		return nil
	}
	envelope, err := readMySQLRestorePrivilegeEnvelopeAt(plans, p.Operation.JobID)
	if err != nil || envelope.Plan.Binding != p.Binding {
		return errors.New("原完整权限计划缺失或变化，未复核当前条件")
	}
	if err = verifyRestoreEnvironmentPublicationAt(environments, p, envelope.Context); err != nil {
		return err
	}
	if envelope.Context.Environment == nil {
		return nil
	}
	if envelope.Context.Maintenance != nil || client.maintenance != nil {
		if !client.maintenance.matches(envelope.Context.Maintenance) {
			return errors.New("原计划维护归属缺失或变化，不能用普通root观察替代")
		}
		if err = client.maintenance.fence(ctx); err != nil {
			return err
		}
	}
	return withMySQLEnvironmentReadLock(ctx, client, func() error {
		schemas, mode, err := observeMySQLEnvironment(client)
		if err != nil || !reflect.DeepEqual(schemas, envelope.Context.Environment.Schemas) || mode != envelope.Context.Environment.SQLMode {
			return errors.New("原依赖库、数据、对象或全局SQL模式已变化；未替换目标或重采条件")
		}
		if client.maintenance != nil {
			if err = client.maintenance.fence(ctx); err != nil {
				return err
			}
		}
		actual, err := captureMySQLRestoreAuthorizationProjected(p.Request, client.query, true, client.maintenance)
		if err != nil {
			return err
		}
		want := p.CurrentTargetAuthorization
		if actual.Mode != want.Mode || actual.Nodes != want.Nodes || actual.SHA256 != want.SHA256 {
			return errors.New("原完整依赖授权条件已变化；未接受新的授权")
		}
		if client.maintenance != nil {
			return client.maintenance.fence(ctx)
		}
		return nil
	})
}

func verifyRestoreEnvironmentCurrent(ctx context.Context, p mysqlRestoreRehearsalPlan) error {
	return verifyRestoreEnvironmentCurrentAt(ctx, mysqlRestoreRehearsalPlans, mysqlRestoreEnvironments, p, managedMySQLBackupClient(ctx, p.Operation.Server))
}

func restorePreparationAttemptAbsent(base string, intent mysqlRestorePreparation) error {
	if _, err := os.Lstat(filepath.Join(base, intent.Request.AttemptID)); !errors.Is(err, os.ErrNotExist) {
		return errors.New("未发布完整计划却存在私有演练状态，未猜测未启动")
	}
	return nil
}
