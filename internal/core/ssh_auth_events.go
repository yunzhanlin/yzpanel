package core

import (
	"context"
	"net/http"
	"time"
)

const SSHAuthJournalLimit = 250

type SSHAuthEvent struct {
	Time   time.Time `json:"time"`
	IP     string    `json:"ip"`
	Method string    `json:"method"`
	Result string    `json:"result"`
}

type SSHAuthEvents struct {
	From      time.Time      `json:"from"`
	To        time.Time      `json:"to"`
	Truncated bool           `json:"truncated"`
	Events    []SSHAuthEvent `json:"events"`
}

func (a *Server) sshAuthEvents(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "SSH 登录日志仅完整主机管理员可见")
		return
	}
	if r.URL.RawQuery != "" {
		fail(w, http.StatusBadRequest, "SSH 登录日志查询参数无效")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	var report SSHAuthEvents
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodGet, "/v1/security/ssh/auth-events", nil, &report) != nil ||
		report.From.IsZero() || report.To.Sub(report.From) != 24*time.Hour || report.Events == nil || len(report.Events) > SSHAuthJournalLimit {
		fail(w, http.StatusServiceUnavailable, "无法读取 SSH 登录日志")
		return
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision {
		fail(w, http.StatusForbidden, "SSH 登录日志权限已变化，请刷新")
		return
	}
	send(w, http.StatusOK, report)
}
