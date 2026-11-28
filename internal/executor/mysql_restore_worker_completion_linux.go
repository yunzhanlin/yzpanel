//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
)

// Independent safety recovery can finish the data and retirement after a
// recovery worker dies. Observing its old worker receipt must not fabricate a
// successful worker, nor leave the already closed data permanently reserved.
// This observer reads original durable authority only; it never executes SQL.
func observeMySQLWholeRecoveryClosedResultAt(ctx context.Context, fs mysqlMaintenanceAuthorityFS, j mysqlJob) (core.DatabaseResult, error) {
	var empty core.DatabaseResult
	op := j.Operation
	if j.Result.RestoreNoWork != nil {
		result, e := observeMySQLWholeNoWorkAt(fs, op)
		if e != nil || core.ValidateDatabaseRestoreNoWork(op, result) != nil || !reflect.DeepEqual(result, j.Result) {
			return empty, errors.New("原未执行结案缺少相同的持久证明")
		}
		return result, nil
	}
	if core.ValidateDatabaseRestoreCleanup(op, j.Result) != nil {
		return empty, errors.New("原任务尚无完整的数据和访问结案")
	}
	p, e := readMySQLRestoreCleanupPendingAt(fs.Guards, op.JobID)
	if e != nil {
		return empty, e
	}
	if _, e = verifyMySQLRestoreCleanupPendingAt(fs, p); e != nil {
		return empty, e
	}
	want := mysqlRestoreCleanupReport(p, "pending", "not_dispatched")
	if !core.SameDatabaseRestoreCleanup(*want.RestoreCleanup, *j.Result.RestoreCleanup) || !core.SameDatabaseBackup(j.Result.Backup, p.Before) {
		return empty, errors.New("原任务与同一数据结案回执不一致")
	}
	status, e := inspectMySQLMaintenanceWorkerAt(ctx, fs.Guards, op.JobID)
	if e != nil || status.State != "completed" || !status.Retired {
		return empty, errors.New("原管理员清理尚未完成，未自动结案恢复控制")
	}
	if e = fenceMySQLMaintenanceDispatch(ctx, op.JobID); e != nil {
		return empty, e
	}
	result := mysqlRestoreCleanupReport(p, "completed", status.State)
	result.Steps = j.Result.Steps
	return result, core.ValidateDatabaseRestoreCleanup(op, result)
}

func completeMySQLWholeRecoveryDataAt(ctx context.Context, base string, fs mysqlMaintenanceAuthorityFS, observed mysqlJob, req MySQLWholeRecoveryRequest, fence func(context.Context) error, observe mysqlWholeRecoveryWorkerObserver) (MySQLWholeRecoveryWorkStatus, error) {
	var empty MySQLWholeRecoveryWorkStatus
	if !validMySQLWholeRecoveryRequest(req, observed) || observed.Recovery == nil || !validMySQLWholeRecovery(observed.Operation, *observed.Recovery) || fence == nil || observe == nil {
		return empty, errors.New("原数据结案缺少相同请求和完整恢复记录")
	}
	lock, e := mysqlWholeRecoveryControllerLockAt(base, observed.Operation.JobID)
	if e != nil {
		return empty, e
	}
	defer lock.Close()
	var j mysqlJob
	if e = mysqlMaintenancePrivateJSON(fs.Jobs, observed.Operation.JobID+".json", 2<<20, &j); e != nil || !reflect.DeepEqual(j, observed) {
		return empty, errors.New("原数据结案期间任务记录变化")
	}
	c, e := readMySQLWholeRecoveryControllerAt(base, j)
	if e != nil || c.Attempts[len(c.Attempts)-1].Request != req {
		return empty, errors.New("原数据结案未指向最新持久请求")
	}
	if j.Recovery.Recovered != nil {
		return inspectMySQLWholeRecoveryWorkerAt(ctx, base, j, observe)
	}
	for _, a := range c.Attempts {
		v, e := observe(ctx, c, a)
		if e != nil || !validMySQLWholeRecoveryWorkerView(v) || !v.Stopped {
			return empty, errors.New("原恢复工作或控制组未核对静止，未结案")
		}
	}
	if e = fence(ctx); e != nil {
		return empty, e
	}
	result, e := observeMySQLWholeRecoveryClosedResultAt(ctx, fs, j)
	if e != nil || result.DatabaseStatus != "ready" {
		return empty, errors.Join(e, errors.New("原数据和管理员尚未全部交付，未结案"))
	}
	if e = fence(ctx); e != nil || ctx.Err() != nil {
		return empty, errors.Join(e, ctx.Err())
	}
	var latest mysqlJob
	if e = mysqlMaintenancePrivateJSON(fs.Jobs, j.Operation.JobID+".json", 2<<20, &latest); e != nil || !reflect.DeepEqual(j, latest) {
		return empty, errors.New("原持久证明核对后任务变化，未结案")
	}
	result.Steps = nil
	r := *j.Recovery
	r.Recovered, r.RecoveredAt = &result, core.Now()
	r.RecoveredBinding = mysqlWholeRecoveryCompletionBinding(r)
	if !validMySQLWholeRecovery(j.Operation, r) {
		return empty, errors.New("原数据结案凭据无效")
	}
	j.Recovery = &r
	if e = writeJSON(filepath.Join(fs.Jobs, j.Operation.JobID+".json"), j); e != nil {
		return empty, e // A visible rename is resolved by the original GET.
	}
	return inspectMySQLWholeRecoveryWorkerAt(ctx, base, j, observe)
}

func CompleteMySQLWholeRecoveryData(ctx context.Context, id string, req MySQLWholeRecoveryRequest) (MySQLWholeRecoveryWorkStatus, error) {
	var empty MySQLWholeRecoveryWorkStatus
	if os.Geteuid() != 0 || !core.ValidID(id) {
		return empty, errors.New("原数据结案只接受本机root与固定任务ID")
	}
	j, e := readMySQLJob(id)
	if e != nil || !validMySQLWholeRecoveryRequest(req, j) || j.Recovery == nil || !validMySQLWholeRecovery(j.Operation, *j.Recovery) {
		return empty, errors.New("原数据结案请求与完整操作不符")
	}
	fs := managedMySQLMaintenanceFS()
	if j.Recovery.Recovered != nil {
		return completeMySQLWholeRecoveryDataAt(ctx, mysqlWholeRecoveryWorkers, fs, j, req, func(context.Context) error { return errors.New("已结案原请求不应重新进入派发围栏") }, observeMySQLWholeRecoveryWorker)
	}
	lease, e := mysqlRestoreProtocolLease(j.Operation)
	if e != nil {
		return empty, e
	}
	defer lease.Close()
	admission, e := lockMySQLJobAdmissionAt(mysqlJobs, id)
	if e != nil {
		return empty, e
	}
	defer admission.Close()
	unlock, e := lockMySQLWholePreparationAt(fs, j.Operation.Server.ID)
	if e != nil {
		return empty, e
	}
	defer unlock()
	return completeMySQLWholeRecoveryDataAt(ctx, mysqlWholeRecoveryWorkers, fs, j, req, func(c context.Context) error { return fenceMySQLMaintenanceDispatch(c, id) }, observeMySQLWholeRecoveryWorker)
}

func mysqlWholeRecoveryCompletionRoutesUsing(m *http.ServeMux, complete func(context.Context, string, MySQLWholeRecoveryRequest) (MySQLWholeRecoveryWorkStatus, error)) {
	m.HandleFunc("POST /v1/databases/jobs/{id}/restore-recovery/complete", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !core.ValidID(r.PathValue("id")) || r.URL.RawQuery != "" {
			respond(w, 400, map[string]string{"error": "原数据结案只接受固定任务ID"})
			return
		}
		var req MySQLWholeRecoveryRequest
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if !readJSON(w, r, &req) {
			return
		}
		if !core.ValidID(req.ID) || req.AfterWorker != "" && !core.ValidID(req.AfterWorker) || !validMySQLPrivilegeSHA(req.OperationSHA) {
			respond(w, 400, map[string]string{"error": "原数据结案请求身份无效"})
			return
		}
		s, e := complete(r.Context(), r.PathValue("id"), req)
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 202, s)
	})
}
