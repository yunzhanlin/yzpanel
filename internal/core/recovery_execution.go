package core

import (
	"net/http"
	"time"
)

type RecoveryExecutionRequest struct {
	ConfirmID         string `json:"confirm_id"`
	SnapshotSHA256    string `json:"snapshot_sha256"`
	PrecheckCheckedAt string `json:"precheck_checked_at"`
	ProgressToken     string `json:"progress_token"`
	Passphrase        string `json:"passphrase"`
}

func ValidRecoveryExecutionRequest(id string, in RecoveryExecutionRequest) bool {
	checked, err := time.Parse(time.RFC3339, in.PrecheckCheckedAt)
	return ValidID(id) && in.ConfirmID == id && validLowerSHA256(in.SnapshotSHA256) &&
		ValidRecoveryProgressToken(in.ProgressToken) && len(in.Passphrase) >= 12 && len(in.Passphrase) <= 256 &&
		err == nil && !checked.After(time.Now().Add(30*time.Second)) && time.Since(checked) <= 15*time.Minute
}

func (a *Server) recoveryExecutionRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/backups/recovery-imports/{id}/execute", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		access, err := a.Store.UserAccess(u.ID)
		if err != nil || !fullAdministrator(access) {
			fail(w, 403, "恢复面板账户和全机配置需要完整管理员权限")
			return
		}
		id := r.PathValue("id")
		var in RecoveryExecutionRequest
		if r.URL.RawQuery != "" || !decode(w, r, &in) {
			if r.URL.RawQuery != "" {
				fail(w, 400, "恢复执行不接受查询参数")
			}
			return
		}
		if !ValidRecoveryExecutionRequest(id, in) {
			fail(w, 400, "请核对原任务编号、密码及最近的恢复预检")
			return
		}
		// Core may be stopped before its response arrives. Persist the actor and
		// original operation before dispatch; never start an unaudited restore.
		if err = a.Store.Audit(u.Username, "recovery.import.execute", id, "requested"); err != nil {
			fail(w, 500, "无法保存恢复操作记录，请核对面板存储后重试")
			return
		}
		var out RecoveryRunStatus
		err = a.Executor.Call(r.Context(), http.MethodPost, "/v1/recovery-imports/"+id+"/execute", in, &out)
		in.Passphrase, in.ProgressToken = "", ""
		if err != nil || out.ID != id || !ValidRecoveryRunStatus(out) {
			// Losing Core's response does not cancel the independent worker.
			// The caller already holds the random read-only progress capability.
			fail(w, 409, "执行状态尚未确认，请读取原任务进度；不要新建任务")
			return
		}
		_ = a.Store.Audit(u.Username, "recovery.import.execute", id, "submitted")
		send(w, 202, out)
	}))
}
