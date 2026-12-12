package core

import (
	"context"
	"net/http"
	"time"
)

func ValidHardeningInventoryView(view string) bool {
	switch view {
	case "services", "startup", "sysv-startup", "accounts", "cron", "ssh", "critical-files", "kernel-audit":
		return true
	default:
		return false
	}
}

func (a *Server) hardeningInventory(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "系统审计清单仅完整主机管理员可见")
		return
	}
	view := r.PathValue("view")
	if !ValidHardeningInventoryView(view) {
		fail(w, http.StatusNotFound, "未知的系统审计清单")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusBadRequest, "系统审计清单不支持附加查询参数")
		return
	}
	deadline := 15 * time.Second
	if view == "startup" {
		deadline = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), deadline)
	defer cancel()
	var report struct {
		View      string              `json:"view"`
		CheckedAt time.Time           `json:"checked_at"`
		Rows      []map[string]string `json:"rows"`
		Partial   bool                `json:"partial"`
		Available bool                `json:"available"`
		Detail    string              `json:"detail,omitempty"`
	}
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodGet, "/v1/software/system-hardening/inventory/"+view, nil, &report) != nil ||
		report.View != view || report.CheckedAt.IsZero() || report.Rows == nil || len(report.Rows) > 256 {
		fail(w, http.StatusServiceUnavailable, "无法读取系统审计清单")
		return
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision {
		fail(w, http.StatusForbidden, "系统审计清单权限已变化，请刷新")
		return
	}
	send(w, http.StatusOK, report)
}
