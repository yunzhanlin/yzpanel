package core

import (
	"errors"
	"net/http"
	"strconv"
	"time"
)

type NginxWorkerSettings struct {
	StatusSocket bool              `json:"status_socket,omitempty"`
	HTTP         NginxHTTPSettings `json:"http"`
	Processes    string            `json:"processes"`
	Connections  uint32            `json:"connections"`
}

func (v NginxWorkerSettings) Valid() bool {
	if !v.HTTP.Valid() || v.Connections < 16 || v.Connections > 65536 {
		return false
	}
	if v.Processes == "auto" {
		return true
	}
	count, err := strconv.Atoi(v.Processes)
	return err == nil && count > 0 && count <= 32 && strconv.Itoa(count) == v.Processes
}

type NginxTuningRequest struct {
	EditStatus       bool                `json:"edit_status,omitempty"`
	EditHTTP         bool                `json:"edit_http,omitempty"`
	ExpectedRevision string              `json:"expected_revision"`
	Settings         NginxWorkerSettings `json:"settings"`
}

type NginxTuningRecovery struct {
	Confirm bool `json:"confirm"`
}

func (in NginxTuningRequest) Valid() bool {
	return nginxServiceRevision.MatchString(in.ExpectedRevision) && in.Settings.Valid()
}

type NginxTuningStatus struct {
	Locked           []string            `json:"locked,omitempty"`
	Removable        []string            `json:"removable,omitempty"`
	Revision         string              `json:"revision,omitempty"`
	Settings         NginxWorkerSettings `json:"settings"`
	ListeningWorkers int                 `json:"listening_workers"`
	RecoveryPending  bool                `json:"recovery_pending"`
}

type NginxTuningResult struct {
	PreviousRevision string            `json:"previous_revision"`
	BackupID         string            `json:"backup_id"`
	Status           NginxTuningStatus `json:"status"`
}

func (out NginxTuningStatus) validReady() bool {
	return !out.RecoveryPending && nginxServiceRevision.MatchString(out.Revision) && out.Settings.Valid() && out.ListeningWorkers > 0 && out.ListeningWorkers <= 1024
}

func (out NginxTuningResult) validFor(in NginxTuningRequest) bool {
	return in.Valid() && out.PreviousRevision == in.ExpectedRevision && ValidID(out.BackupID) &&
		out.Status.Revision != out.PreviousRevision && out.Status.validReady() && out.Status.Settings == in.Settings
}

func (a *Server) nginxTuning(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "Nginx 性能配置需要完整服务器管理权限")
		return
	}
	if r.URL.RawQuery != "" {
		fail(w, http.StatusBadRequest, "Nginx 性能配置选项无效")
		return
	}
	if a.Executor == nil {
		fail(w, http.StatusServiceUnavailable, "Nginx 执行服务不可用")
		return
	}
	current := func() bool {
		latest, err := a.Store.UserAccess(u.ID)
		if err != nil || latest.Revision != access.Revision {
			fail(w, http.StatusForbidden, "Nginx 性能配置权限已变化，请刷新")
			return false
		}
		return true
	}
	const path = "/v1/runtimes/nginx/tuning"
	if r.Method == http.MethodGet {
		var out NginxTuningStatus
		err := a.Executor.Call(r.Context(), http.MethodGet, path, nil, &out)
		if err != nil {
			fail(w, http.StatusConflict, err.Error())
		} else if !out.RecoveryPending && !out.validReady() {
			fail(w, http.StatusServiceUnavailable, "Nginx 性能配置无法核对")
		} else if current() {
			send(w, http.StatusOK, out)
		}
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(195 * time.Second))
	if r.URL.Path == "/api/runtimes/nginx/tuning/recover" {
		var in NginxTuningRecovery
		if !decode(w, r, &in) {
			return
		}
		if !in.Confirm {
			fail(w, http.StatusBadRequest, "需要确认处理原配置恢复记录")
			return
		}
		const action = "nginx.tuning.recover"
		if a.Store.Audit(u.Username, action+".requested", "nginx", "requested") != nil {
			fail(w, http.StatusServiceUnavailable, "无法保存 Nginx 恢复请求")
			return
		}
		var out struct {
			Recovered bool `json:"recovered"`
		}
		err := a.Executor.Call(r.Context(), http.MethodPost, path+"/recover", in, &out)
		if err != nil || !out.Recovered {
			_ = a.Store.Audit(u.Username, action, "nginx", "unverified")
			fail(w, http.StatusConflict, "Nginx 性能配置恢复仍待核对")
		} else if a.Store.Audit(u.Username, action, "nginx", "recovered") != nil {
			fail(w, http.StatusServiceUnavailable, "恢复回执记录失败，请刷新核对")
		} else if current() {
			send(w, http.StatusOK, out)
		}
		return
	}

	var in NginxTuningRequest
	if !decode(w, r, &in) {
		return
	}
	if !in.Valid() {
		fail(w, http.StatusBadRequest, "Nginx 工作进程、连接数或 HTTP 参数无效")
		return
	}
	const action = "nginx.tuning.apply"
	if a.Store.Audit(u.Username, action+".requested", in.ExpectedRevision, "requested") != nil {
		fail(w, http.StatusServiceUnavailable, "无法保存 Nginx 调优请求")
		return
	}
	var out NginxTuningResult
	err = a.Executor.Call(r.Context(), http.MethodPost, path, in, &out)
	if err != nil || !out.validFor(in) {
		var refusal *ExecutorHTTPError
		if errors.As(err, &refusal) && refusal.Status == http.StatusConflict &&
			(refusal.Code == "nginx_tuning_not_started" || refusal.Code == "nginx_tuning_rolled_back") {
			_ = a.Store.Audit(u.Username, action, in.ExpectedRevision, refusal.Code)
			fail(w, http.StatusConflict, refusal.Message)
			return
		}
		_ = a.Store.Audit(u.Username, action, in.ExpectedRevision, "unverified")
		fail(w, http.StatusServiceUnavailable, "Nginx 性能配置结果待核对，请刷新")
		return
	}
	if a.Store.Audit(u.Username, action, out.BackupID, out.Status.Revision) != nil {
		fail(w, http.StatusServiceUnavailable, "Nginx 已返回生效结果，记录写入失败，请刷新")
	} else if current() {
		send(w, http.StatusOK, out)
	}
}
