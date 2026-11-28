package core

import (
	"database/sql"
	"errors"
	"net/http"
	"time"
)

type databaseRestoreRecoveryView struct {
	JobID          string                                 `json:"job_id"`
	OperationSHA   string                                 `json:"operation_SHA256"`
	TaskState      string                                 `json:"task_state"`
	TaskError      string                                 `json:"task_error,omitempty"`
	Controls       []DatabaseRestoreRecoveryControl       `json:"controls"`
	Current        *DatabaseRestoreRecoveryWorkStatus     `json:"current,omitempty"`
	RecordedResult *databaseRestoreRecoveryRecordedResult `json:"recorded_result,omitempty"`
	StatusError    string                                 `json:"status_error,omitempty"`
	CanStart       bool                                   `json:"can_start"`
	CanResume      bool                                   `json:"can_resume"`
}

func (a *Server) databaseRestoreRecoveryRoutes(m *http.ServeMux) {
	a.databaseRestoreRecoveryRoutesUsing(m, installedDatabaseRestoreRecoveryRuntime)
}

func (a *Server) databaseRestoreRecoveryRoutesUsing(m *http.ServeMux, verify databaseRestoreRecoveryRuntimeCheck) {
	admin := func(w http.ResponseWriter, u identity) bool {
		access, e := a.Store.UserAccess(u.ID)
		if e != nil || !fullAdministrator(access) {
			fail(w, 403, "恢复数据库访问与实例账户需要完整管理员权限")
			return false
		}
		return true
	}
	m.HandleFunc("GET /api/databases/jobs/{id}/restore-recovery", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if !admin(w, u) {
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength != 0 || !ValidID(r.PathValue("id")) {
			fail(w, 400, "恢复状态只接受原任务编号")
			return
		}
		op, state, message, e := databaseRestoreRecoveryOperation(a.Store.DB, r.PathValue("id"))
		if e != nil {
			fail(w, 404, "没有可核对的原整实例恢复任务")
			return
		}
		all, e := a.Store.databaseRestoreRecoveryControls(op.JobID)
		if e != nil {
			fail(w, 409, "原恢复控制历史无法完整读取")
			return
		}
		for _, c := range all {
			if validateDatabaseRestoreRecoveryControl(op, c) != nil {
				fail(w, 409, "原控制记录与操作绑定不一致")
				return
			}
		}
		out := databaseRestoreRecoveryView{JobID: op.JobID, OperationSHA: DatabaseRestoreOperationSHA256(op), TaskState: state, TaskError: message, Controls: all, RecordedResult: recordedDatabaseRestoreRecoveryResult(op, all)}
		root, e := readDatabaseRestoreRecoveryLatest(r.Context(), a.Executor, op)
		if e != nil {
			out.StatusError = "执行服务原状态暂不可核对；保留历史，不提交任何操作"
		} else {
			current := projectDatabaseRestoreRecoveryDeliveredCleanup(op, root, all)
			out.Current = &current
			database, dbErr := a.Store.Database(op.Database.ID)
			failed := (state == "failed" || state == "needs_attention") && dbErr == nil && database.Status == "needs_attention" && database.Revision == op.PreviousDatabase.Revision
			out.CanStart = failed && len(all) == 0 && (root.State == "not_dispatched" || root.Recovery.State == "recovered" && root.Quiescent)
			if len(all) > 0 {
				last := all[len(all)-1]
				out.CanResume = failed && last.State == "interrupted" && root.Quiescent && root.Recovery.State == "prepared" && root.WorkerID == root.LatestWorkerID && (root.State == "interrupted" || root.State == "dispatch_unconfirmed")
			}
		}
		send(w, 200, out) // GET never mutates Core observations or Root state.
	}))
	m.HandleFunc("POST /api/databases/jobs/{id}/restore-recovery", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if !admin(w, u) {
			return
		}
		if r.URL.RawQuery != "" || !ValidID(r.PathValue("id")) {
			fail(w, 400, "恢复控制只接受原任务编号")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		var in struct {
			RequestID    string `json:"request_id"`
			AfterWorker  string `json:"after_worker,omitempty"`
			OperationSHA string `json:"operation_SHA256"`
			Password     string `json:"password"`
			Code         string `json:"code"`
		}
		if !decode(w, r, &in) {
			return
		}
		if !a.allowedScope(r, "database-restore-recovery-proof:"+u.ID) {
			fail(w, 429, "恢复二次认证请求过于频繁，请稍后重试")
			return
		}
		proofErr := a.Store.VerifyAccountProof(u.Username, in.Password, in.Code, a.accountSecretKey, time.Now())
		in.Password, in.Code = "", ""
		if proofErr != nil {
			_ = a.Store.Audit(u.Username, "mysql.restore_recovery.authorize", r.PathValue("id"), "failed")
			fail(w, 403, "恢复操作二次认证失败")
			return
		}
		op, _, _, e := databaseRestoreRecoveryOperation(a.Store.DB, r.PathValue("id"))
		request := DatabaseRestoreRecoveryRequest{ID: in.RequestID, AfterWorker: in.AfterWorker, OperationSHA: in.OperationSHA}
		if e != nil || !ValidDatabaseRestoreRecoveryRequest(request, op) || r.Header.Get("Idempotency-Key") != request.ID {
			fail(w, 409, "请核对原任务、完整操作摘要和同一恢复请求编号")
			return
		}
		// A retry of the same intention is read-only and remains readable if
		// Root is offline or the installed package has since changed.
		prior, e := a.Store.DatabaseRestoreRecoveryControl(request.ID)
		if e == nil {
			if prior.JobID != op.JobID || prior.Request != request {
				fail(w, 409, "原请求编号不能改作另一恢复意图")
				return
			}
			send(w, 202, prior)
			return
		}
		if !errors.Is(e, sql.ErrNoRows) {
			fail(w, 409, "原请求记录无法完整核对，未覆盖")
			return
		}
		all, e := a.Store.databaseRestoreRecoveryControls(op.JobID)
		if e != nil {
			fail(w, 409, "原控制历史暂不可核对")
			return
		}
		if request.AfterWorker == "" && len(all) > 0 {
			prior := all[len(all)-1]
			if validateDatabaseRestoreRecoveryControl(op, prior) != nil {
				fail(w, 409, "原控制历史损坏，未新建尝试")
				return
			}
			send(w, 202, prior) // Another start is never an implicit resume.
			return
		}
		if e = requireDatabaseRestoreRecoveryRuntime(r.Context(), a.Executor, op, verify); e != nil {
			fail(w, 409, e.Error())
			return
		}
		root, e := readDatabaseRestoreRecoveryLatest(r.Context(), a.Executor, op)
		if e != nil {
			fail(w, 503, e.Error())
			return
		}
		control, e := a.Store.ReserveDatabaseRestoreRecovery(op.JobID, request, root, u.Username)
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		send(w, 202, control) // Background loop alone dispatches the saved ID.
	}))
}

// The worker receipt freezes its original data decision, including cleanup
// still pending at that moment. Only the exact same observation plus the
// already delivered, typed cleanup result can advance this read-only view.
// Keep Root's snapshot, each control's history and all durable rows unchanged.
func projectDatabaseRestoreRecoveryDeliveredCleanup(op DatabaseOperation, root DatabaseRestoreRecoveryWorkStatus, all []DatabaseRestoreRecoveryControl) DatabaseRestoreRecoveryWorkStatus {
	if root.Recovery.State != "recovered" || root.Recovery.CleanupState != "pending" || root.WorkerID == "" || !root.Quiescent || root.State == "running" || len(all) == 0 {
		return root
	}
	last := all[len(all)-1]
	if last.State != "completed" || last.Completion == nil || validateDatabaseRestoreRecoveryControl(op, last) != nil || last.Completion.Status != root {
		return root
	}
	cleanup := last.Completion.Result.RestoreCleanup
	if cleanup != nil && cleanup.State == "completed" {
		root.Recovery.CleanupState = "completed"
	}
	return root
}
