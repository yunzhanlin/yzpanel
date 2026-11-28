//go:build linux

package executor

import (
	"context"
	"errors"
)

type mysqlRestoreRehearsalRunner func(context.Context, string, string, mysqlRehearsalRequest, *mysqlRehearsalPrivilegeContext) (mysqlRehearsalRecord, error)

// Consume the published plan, not a newly observed authorization graph. This
// dispatcher is also used for the last observation before target replacement.
// The default plan producer remains Format2 until end-to-end acceptance.
func rehearseMySQLRestorePlanAt(ctx context.Context, plans, registry, backups string, p mysqlRestoreRehearsalPlan) (mysqlRehearsalRecord, error) {
	return rehearseMySQLRestorePlanWithEnvironmentAt(ctx, plans, registry, backups, mysqlRestoreEnvironments, p)
}

func rehearseMySQLRestorePlanWithEnvironmentAt(ctx context.Context, plans, registry, backups, environments string, p mysqlRestoreRehearsalPlan) (mysqlRehearsalRecord, error) {
	return rehearseMySQLRestorePlanUsing(ctx, plans, registry, backups, p, func(ctx context.Context, registry, backups string, in mysqlRehearsalRequest, c *mysqlRehearsalPrivilegeContext) (mysqlRehearsalRecord, error) {
		return importMySQLRehearsalEnvironmentAt(ctx, registry, backups, environments, in, c, nil)
	})
}

func rehearseMySQLRestorePlanUsing(ctx context.Context, plans, registry, backups string, p mysqlRestoreRehearsalPlan, run mysqlRestoreRehearsalRunner) (mysqlRehearsalRecord, error) {
	var empty mysqlRehearsalRecord
	if !validRestoreRehearsalPlan(p) || run == nil {
		return empty, errors.New("原恢复演练计划或执行器无效，未启动导入")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	var execution *mysqlRehearsalPrivilegeContext
	if p.Format == 3 {
		// Both publications must still match the guard's original plan. Missing
		// files do not authorize recapture, a new attempt or a legacy import.
		saved, err := readRestoreRehearsalPlanAt(plans, p.Operation.JobID)
		if err != nil || saved.Binding != p.Binding {
			return empty, errors.New("原完整权限恢复计划缺失或变化，未重建或降级执行")
		}
		envelope, err := readMySQLRestorePrivilegeEnvelopeAt(plans, p.Operation.JobID)
		if err != nil || envelope.Plan.Binding != p.Binding {
			return empty, errors.New("原恢复权限上下文缺失或变化，未重新采集或回退旧导入")
		}
		execution = &envelope.Context
	}
	// An uncertain importer result is returned to the existing guard/recovery
	// protocol. This layer never retries SQL or substitutes another plan.
	return run(ctx, registry, backups, p.Request, execution)
}
