package core

import (
	"errors"
	"net/http"
	"time"

	"local/panel/internal/sshconfig"
)

type sshAccountProof struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (a *Server) requireSSHProof(w http.ResponseWriter, r *http.Request, u identity, proof sshAccountProof) bool {
	if !a.allowedScope(r, "ssh-change-proof") {
		fail(w, 429, "SSH 验证请求过于频繁，请稍后重试")
		return false
	}
	if err := a.Store.VerifyAccountProof(u.Username, proof.Password, proof.Code, a.accountSecretKey, time.Now()); err != nil {
		_ = a.Store.Audit(u.Username, "ssh.change.authorize", "ssh", "failed")
		fail(w, 403, "SSH 操作二次认证失败")
		return false
	}
	return true
}

func sendOwnedSSHStatus(w http.ResponseWriter, out SSHChangeStatus) {
	out.Owner, out.Owned = "", true
	if out.Phase == "pending_login" && out.ConfirmationCommand != "" && out.Deadline > time.Now().Unix() && ValidID(out.ID) {
		out.ConfirmationCommand = "sudo /opt/panel/current/bin/panel-executor --ssh-confirm-login " + out.ID
	} else {
		out.ConfirmationCommand = ""
	}
	send(w, 200, out)
}

func (a *Server) readOwnedSSHStatus(r *http.Request, in sshChangeIntent) (SSHChangeStatus, error) {
	var out SSHChangeStatus
	if err := a.Executor.Call(r.Context(), http.MethodGet, "/v1/security/ssh/change/"+in.ID, nil, &out); err != nil {
		return out, errors.New("SSH 原请求状态暂不可核对，未重新提交")
	}
	if out.Phase == "none" && out.ID == "" && out.Owner == "" && out.Settings == nil && !out.Pending && !out.ProofReady && out.SourceRevision == "" && out.Deadline == 0 && out.ConfirmationCommand == "" {
		observed, err := a.Store.sshChangeWasObserved(in)
		if err != nil || observed {
			return out, errors.New("曾核对的 SSH 恢复记录缺失，拒绝重新建立或覆盖")
		}
		return SSHChangeStatus{ID: in.ID, Phase: "reserved", Pending: true, Owned: true, Settings: &in.Settings, SourceRevision: in.SourceRevision}, nil
	}
	return out, checkedSSHStatus(in, out)
}

func (a *Server) sshChangeMutationRoutes(m *http.ServeMux) {
	admin := func(w http.ResponseWriter, u identity) bool {
		role, _, err := a.Store.appUserRole(u.ID)
		if err != nil || role != "admin" {
			fail(w, 403, "SSH 配置变更仅管理员可操作")
			return false
		}
		return true
	}
	m.HandleFunc("POST /api/security/ssh/apply", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if !admin(w, u) {
			return
		}
		var in struct {
			Settings       sshconfig.Settings `json:"settings"`
			SourceRevision string             `json:"source_revision"`
			Password       string             `json:"password"`
			Code           string             `json:"code"`
		}
		if !decode(w, r, &in) || !a.requireSSHProof(w, r, u, sshAccountProof{in.Password, in.Code}) {
			return
		}
		intent, err := a.Store.reserveSSHChange(r.Header.Get("Idempotency-Key"), u.ID, u.Username, in.SourceRevision, in.Settings)
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		before, err := a.readOwnedSSHStatus(r, intent)
		if err != nil {
			fail(w, 503, err.Error())
			return
		}
		if before.Phase != "reserved" && before.Phase != "prepared" {
			if err := a.Store.observeSSHChange(intent, before); err != nil {
				fail(w, 503, "原 SSH 回执或审计无法核对")
				return
			}
			sendOwnedSSHStatus(w, before)
			return
		}
		firewall, err := a.Store.Firewall()
		if err != nil {
			fail(w, 503, "无法读取现有防火墙策略，SSH 请求仍保留")
			return
		}
		var out SSHChangeStatus
		payload := SSHChangeRequest{ID: intent.ID, Actor: intent.Actor, Settings: intent.Settings, SourceRevision: intent.SourceRevision, Firewall: firewall}
		if err := a.Executor.Call(r.Context(), http.MethodPost, "/v1/security/ssh/apply", payload, &out); err != nil {
			fail(w, 503, "SSH 应用结果待核对，请读取原请求；未新建其他变更")
			return
		}
		if err := a.Store.observeSSHChange(intent, out); err != nil {
			fail(w, 503, "SSH 回执或审计尚未核对，请读取原请求")
			return
		}
		sendOwnedSSHStatus(w, out)
	}))
	m.HandleFunc("GET /api/security/ssh/change/{id}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if !admin(w, u) {
			return
		}
		intent, err := a.Store.sshChangeIntent(r.PathValue("id"), u.ID)
		if err != nil {
			fail(w, 404, err.Error())
			return
		}
		out, err := a.readOwnedSSHStatus(r, intent)
		if err != nil {
			fail(w, 503, err.Error())
			return
		}
		sendOwnedSSHStatus(w, out)
	}))
	for _, operation := range []string{"commit", "rollback"} {
		m.HandleFunc("POST /api/security/ssh/change/{id}/"+operation, a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
			if !admin(w, u) {
				return
			}
			var proof sshAccountProof
			if !decode(w, r, &proof) || !a.requireSSHProof(w, r, u, proof) {
				return
			}
			intent, err := a.Store.sshChangeIntent(r.PathValue("id"), u.ID)
			if err != nil {
				fail(w, 404, err.Error())
				return
			}
			before, err := a.readOwnedSSHStatus(r, intent)
			if err != nil || operation == "commit" && (before.Phase != "committed" && (before.Phase != "pending_login" || !before.ProofReady || before.Deadline <= time.Now().Unix())) || operation == "rollback" && (before.Phase == "reserved" || before.Phase == "committed") {
				fail(w, 409, "SSH 当前阶段或新连接证明不满足操作条件，请先核对原请求")
				return
			}
			if err := a.Store.noteSSHChange(intent, operation+"_requested"); err != nil {
				fail(w, 503, "SSH 操作审计无法持久化，未执行")
				return
			}
			var out SSHChangeStatus
			payload := struct {
				ID    string `json:"id"`
				Actor string `json:"actor"`
			}{intent.ID, intent.Actor}
			if err := a.Executor.Call(r.Context(), http.MethodPost, "/v1/security/ssh/"+operation, payload, &out); err != nil {
				fail(w, 503, "SSH 操作结果待核对，请读取原请求；恢复计时器保持独立运行")
				return
			}
			want := "committed"
			if operation == "rollback" {
				want = "rolled_back"
			}
			if out.Phase != want || a.Store.observeSSHChange(intent, out) != nil {
				fail(w, 503, "SSH 最终回执尚未核对，请读取原请求")
				return
			}
			sendOwnedSSHStatus(w, out)
		}))
	}
}
