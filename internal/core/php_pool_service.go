package core

import (
	"errors"
	"net/http"
)

func ValidPHPServiceInvocation(value string) bool {
	return ValidID(value) && value != "00000000000000000000000000000000"
}

type PHPPoolRestartRequest struct {
	Invocation string `json:"expected_invocation"`
}

type PHPPoolRestartResult struct {
	InstanceID string `json:"instance_id"`
	Invocation string `json:"invocation"`
}

func (a *Server) phpPoolRestart(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "重启 PHP-FPM 需要完整主机管理员权限")
		return
	}
	id := r.PathValue("id")
	var in PHPPoolRestartRequest
	if !decode(w, r, &in) {
		return
	}
	if !ValidID(id) || r.URL.RawQuery != "" || r.URL.ForceQuery || !ValidPHPServiceInvocation(in.Invocation) {
		fail(w, http.StatusBadRequest, "请重新核对该站点的 PHP-FPM 状态")
		return
	}
	site, err := a.Store.Site(id)
	if err != nil {
		fail(w, http.StatusNotFound, "站点不存在")
		return
	}
	instance := PHPInstanceID(site)
	if site.Status != "running" || site.PHPVersionID == "" || site.Settings.Mode != "files" ||
		(site.RuntimeInstanceID != "" && site.RuntimeInstanceID != instance) {
		fail(w, http.StatusConflict, "站点的 PHP-FPM 未处于可重启的受管状态")
		return
	}
	var pending bool
	if err := a.Store.DB.QueryRowContext(r.Context(), `SELECT EXISTS(SELECT 1 FROM jobs
		WHERE site_id=? AND state IN ('queued','running','needs_attention'))`, id).Scan(&pending); err != nil || pending {
		fail(w, http.StatusConflict, "请先核对该网站的原任务")
		return
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision || !fullAdministrator(current) || len(current.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "PHP-FPM 操作权限已变化")
		return
	}
	const action = "php.fpm.restart"
	if err := a.Store.Audit(u.Username, action+".requested", site.Domain, in.Invocation); err != nil {
		fail(w, http.StatusServiceUnavailable, "无法保存 PHP-FPM 重启请求记录")
		return
	}
	var out PHPPoolRestartResult
	var callErr error
	if a.Executor != nil {
		callErr = a.Executor.Call(r.Context(), http.MethodPost, "/v1/php/pools/"+instance+"/restart", in, &out)
	}
	var rejection *ExecutorHTTPError
	if errors.As(callErr, &rejection) && rejection.Status == http.StatusConflict {
		_ = a.Store.Audit(u.Username, action, site.Domain, "not_started")
		fail(w, http.StatusConflict, rejection.Message)
		return
	}
	if callErr != nil || out.InstanceID != instance || !ValidPHPServiceInvocation(out.Invocation) || out.Invocation == in.Invocation {
		_ = a.Store.Audit(u.Username, action, site.Domain, "unverified")
		fail(w, http.StatusServiceUnavailable, "暂时无法确认重启结果，请重新核对该站点的 PHP-FPM 状态")
		return
	}
	if err := a.Store.Audit(u.Username, action, site.Domain, out.Invocation); err != nil {
		fail(w, http.StatusServiceUnavailable, "已观察到新的 PHP-FPM 服务进程，结果记录写入失败")
		return
	}
	send(w, http.StatusOK, out)
}
