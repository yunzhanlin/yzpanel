package core

import (
	"net/http"
	"time"
)

type FPMStatus struct {
	PeakQueue          *uint64 `json:"peak_queue,omitempty"`
	Idle               uint64  `json:"idle"`
	Active             uint64  `json:"active"`
	Total              uint64  `json:"total"`
	Accepted           uint64  `json:"accepted"`
	Slow               uint64  `json:"slow"`
	PeakActive         uint64  `json:"peak_active"`
	MaxChildrenReached uint64  `json:"max_children_reached"`
	StartedAt          uint64  `json:"started_at"`
}

type PHPPoolMetrics struct {
	FPM            *FPMStatus `json:"fpm,omitempty"`
	StatusEnabled  bool       `json:"status_enabled,omitempty"`
	ListenQueue    *uint64    `json:"listen_queue,omitempty"`
	ListenQueueLen *uint64    `json:"listen_queue_len,omitempty"`
	Workers        *uint64    `json:"workers,omitempty"`
	Tasks          *uint64    `json:"tasks,omitempty"`
	MemoryBytes    *uint64    `json:"memory_bytes,omitempty"`
	CPUNanoseconds *uint64    `json:"cpu_nanoseconds,omitempty"`
}

type PHPPoolDiagnostics struct {
	SiteID            string         `json:"site_id"`
	ReleaseID         string         `json:"release_id"`
	InstanceID        string         `json:"instance_id"`
	State             string         `json:"state"`
	SampledAt         string         `json:"sampled_at"`
	Metrics           PHPPoolMetrics `json:"metrics"`
	Journal           string         `json:"journal,omitempty"`
	JournalState      string         `json:"journal_state"`
	LogTruncated      bool           `json:"log_truncated,omitempty"`
	SlowLog           string         `json:"slow_log,omitempty"`
	SlowLogState      string         `json:"slow_log_state,omitempty"`
	SlowLogSeconds    int            `json:"slow_log_seconds,omitempty"`
	SlowLogTruncated  bool           `json:"slow_log_truncated,omitempty"`
	FPMConfig         string         `json:"fpm_config,omitempty"`
	FPMConfigState    string         `json:"fpm_config_state,omitempty"`
	ServiceInvocation string         `json:"service_invocation,omitempty"`
}

func (a *Server) checkPHPSlowLogChange(w http.ResponseWriter, actor identity, old, next *PHPSettings) bool {
	if PHPSlowLogSeconds(old) == PHPSlowLogSeconds(next) {
		return true
	}
	access, err := a.Store.UserAccess(actor.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "变更 PHP 慢日志需要完整管理员权限")
		return false
	}
	return true
}

func (a *Server) phpPoolDiagnostics(w http.ResponseWriter, r *http.Request, u identity) {
	id := r.PathValue("id")
	site, err := a.Store.Site(id)
	scope := r.URL.RawQuery
	if err != nil || !ValidID(id) || site.PHPVersionID == "" || site.Settings.Mode != "files" ||
		scope != "" && scope != "scope=metrics" && scope != "scope=service" && scope != "scope=slow" && scope != "scope=config" {
		fail(w, http.StatusNotFound, "没有找到绑定 PHP-FPM 的站点")
		return
	}
	instance := PHPInstanceID(site)
	if site.RuntimeInstanceID != "" && site.RuntimeInstanceID != instance {
		fail(w, http.StatusConflict, "站点的 PHP 绑定正在变更，请刷新后重试")
		return
	}
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || len(access.SiteIDs) > 0 && !containsMenu(access.SiteIDs, id) {
		fail(w, http.StatusForbidden, "站点访问权限无法核对")
		return
	}
	canReadLogs := fullAdministrator(access) && len(access.SiteIDs) == 0
	readJournal := canReadLogs && (scope == "" || scope == "scope=service")
	readSlowLog := canReadLogs && (scope == "" || scope == "scope=slow")
	readConfig := canReadLogs && scope == "scope=config"
	path := "/v1/php/pools/" + instance + "/diagnostics"
	switch {
	case readJournal && readSlowLog:
		path += "?journal=1"
	case readJournal, readSlowLog, readConfig:
		path += "?" + scope
	}

	var out PHPPoolDiagnostics
	err = a.Executor.Call(r.Context(), http.MethodGet, path, nil, &out)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "无法核对该站点的 PHP-FPM 状态和负载")
		return
	}
	latest, latestErr := a.Store.Site(id)
	if latestErr != nil || latest.SettingsRevision != site.SettingsRevision || latest.RuntimeInstanceID != site.RuntimeInstanceID ||
		PHPInstanceID(latest) != instance || out.SiteID != id || out.ReleaseID != site.PHPVersionID || out.InstanceID != instance {
		fail(w, http.StatusConflict, "站点的 PHP 绑定已变化，请刷新后重试")
		return
	}
	if _, err := time.Parse(time.RFC3339, out.SampledAt); err != nil {
		fail(w, http.StatusServiceUnavailable, "PHP-FPM 采样时间无效")
		return
	}
	latestAccess, accessErr := a.Store.UserAccess(u.ID)
	if accessErr != nil || latestAccess.Revision != access.Revision {
		fail(w, http.StatusForbidden, "站点权限已变化，请刷新后重试")
		return
	}
	if !canReadLogs || site.Status != "running" || scope != "scope=metrics" ||
		out.State != "running" || !ValidPHPServiceInvocation(out.ServiceInvocation) {
		out.ServiceInvocation = ""
	}
	if !readJournal {
		out.Journal, out.JournalState, out.LogTruncated = "", "restricted", false
	}
	if !readSlowLog {
		out.SlowLog, out.SlowLogState, out.SlowLogTruncated = "", "restricted", false
	}
	if !readConfig {
		out.FPMConfig, out.FPMConfigState = "", ""
		if scope == "scope=config" {
			out.FPMConfigState = "restricted"
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	send(w, http.StatusOK, out)
}
