package core

import (
	"errors"
	"net/http"
	"regexp"
)

var nginxServiceRevision = regexp.MustCompile("^[a-f0-9]{64}$")

type NginxReloadRequest struct {
	ExpectedRevision string `json:"expected_revision"`
}

func (in NginxReloadRequest) Valid() bool {
	return nginxServiceRevision.MatchString(in.ExpectedRevision)
}

type NginxReloadResult struct {
	PreviousRevision string `json:"previous_revision"`
	Revision         string `json:"revision"`
	MainPID          int    `json:"main_pid"`
}

func (out NginxReloadResult) ValidFor(in NginxReloadRequest) bool {
	return in.Valid() && out.PreviousRevision == in.ExpectedRevision && out.Revision != out.PreviousRevision && nginxServiceRevision.MatchString(out.Revision) && out.MainPID > 1
}

func (a *Server) nginxReload(w http.ResponseWriter, r *http.Request, u identity) {
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "重载 Nginx 需要完整服务器管理权限")
		return
	}
	var in NginxReloadRequest
	if !decode(w, r, &in) {
		return
	}
	if r.URL.RawQuery != "" || !in.Valid() {
		fail(w, http.StatusBadRequest, "请重新检查 Nginx 配置和运行状态")
		return
	}
	const action = "nginx.service.reload"
	if err := a.Store.Audit(u.Username, action+".requested", in.ExpectedRevision, "requested"); err != nil {
		fail(w, http.StatusServiceUnavailable, "无法保存重载请求记录")
		return
	}
	var out NginxReloadResult
	err = a.Executor.Call(r.Context(), http.MethodPost, "/v1/runtimes/nginx/reload", in, &out)
	if err != nil || !out.ValidFor(in) {
		var response *ExecutorHTTPError
		if errors.As(err, &response) && response.Status == http.StatusConflict && response.Code == "nginx_reload_not_started" && response.OperationID == in.ExpectedRevision {
			_ = a.Store.Audit(u.Username, action, in.ExpectedRevision, "not_started")
			fail(w, http.StatusConflict, response.Message)
			return
		}
		_ = a.Store.Audit(u.Username, action, in.ExpectedRevision, "unverified")
		fail(w, http.StatusServiceUnavailable, "无法确认 Nginx 重载结果，请刷新服务状态后核对")
		return
	}
	if err := a.Store.Audit(u.Username, action, in.ExpectedRevision, out.Revision); err != nil {
		fail(w, http.StatusServiceUnavailable, "已观察到新的 Nginx 工作进程，结果记录写入失败，请刷新核对")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	send(w, http.StatusOK, out)
}

func (a *Server) nginxRuntimeInspection(w http.ResponseWriter, r *http.Request, u identity) {
	access, err := a.Store.UserAccess(u.ID)
	if err != nil {
		fail(w, http.StatusForbidden, "无法核对 Nginx 诊断权限")
		return
	}
	canReadConfig := fullAdministrator(access) && len(access.SiteIDs) == 0
	var out map[string]any
	readErr := a.Executor.Call(r.Context(), http.MethodGet, "/v1/runtimes/nginx/inspection", nil, &out)
	latest, err := a.Store.UserAccess(u.ID)
	if err != nil || latest.Revision != access.Revision {
		fail(w, http.StatusForbidden, "Nginx 诊断权限已变化，请刷新后重试")
		return
	}
	if readErr != nil || out == nil {
		message := "无法读取 Nginx 服务状态"
		if canReadConfig && readErr != nil {
			message = readErr.Error()
		}
		fail(w, http.StatusServiceUnavailable, message)
		return
	}
	if !canReadConfig {
		for _, key := range []string{"reload_revision", "service_revision", "service_actions", "config_content", "config_check_output", "config_path", "config_sha256"} {
			delete(out, key)
		}
		out["config_restricted"] = true
	}
	w.Header().Set("Cache-Control", "no-store")
	send(w, http.StatusOK, out)
}

func (a *Server) nginxRuntimeDiagnostics(w http.ResponseWriter, r *http.Request, u identity) {
	metricsOnly := r.URL.RawQuery == "scope=metrics"
	if !metricsOnly && r.URL.RawQuery != "" {
		fail(w, http.StatusBadRequest, "无效的 Nginx 诊断选项")
		return
	}
	access, err := a.Store.UserAccess(u.ID)
	if err != nil {
		fail(w, http.StatusForbidden, "无法核对 Nginx 诊断权限")
		return
	}
	canReadLogs := !metricsOnly && fullAdministrator(access) && len(access.SiteIDs) == 0
	path := "/v1/runtimes/nginx/diagnostics"
	if !canReadLogs {
		path += "?metrics=1"
	}
	var out map[string]any
	if err := a.Executor.Call(r.Context(), http.MethodGet, path, nil, &out); err != nil || out == nil {
		fail(w, http.StatusServiceUnavailable, "无法读取 Nginx 服务诊断")
		return
	}
	latest, err := a.Store.UserAccess(u.ID)
	if err != nil || latest.Revision != access.Revision {
		fail(w, http.StatusForbidden, "Nginx 诊断权限已变化，请刷新后重试")
		return
	}
	if !canReadLogs {
		connections := out["connections"]
		out = map[string]any{
			"metrics": out["metrics"], "checked_at": out["checked_at"],
			"metrics_error": out["metrics_error"], "sample_generation": out["sample_generation"], "log_restricted": true,
		}
		if metricsOnly && fullAdministrator(access) && len(access.SiteIDs) == 0 && connections != nil {
			out["connections"] = connections
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	send(w, http.StatusOK, out)
}
