package core

import (
	"context"
	"net/http"
	"regexp"
	"time"
	"unicode/utf8"
)

var hardeningServiceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,180}\.service$`)

func ValidHardeningServiceName(name string) bool {
	return hardeningServiceName.MatchString(name)
}

const HardeningServiceJournalLimit = 32 << 10

type HardeningServiceStatus struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	LoadState   string `json:"load_state"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	Startup     string `json:"startup_state"`
	MainPID     int    `json:"main_pid"`
	Invocation  string `json:"invocation_id"`
	Fragment    string `json:"fragment_path"`
	DropInPaths string `json:"drop_in_paths"`
	ServiceUser string `json:"service_user"`
	Result      string `json:"result"`
}

type HardeningServiceDetail struct {
	HardeningServiceStatus
	CheckedAt        time.Time `json:"checked_at"`
	JournalState     string    `json:"journal_state"`
	Journal          string    `json:"journal"`
	JournalTruncated bool      `json:"journal_truncated"`
}

func (d HardeningServiceDetail) ValidFor(unit string) bool {
	if d.Name != unit || !ValidHardeningServiceName(unit) || d.CheckedAt.IsZero() || d.MainPID < 0 ||
		d.LoadState == "" || d.LoadState == "not-found" || d.ActiveState == "" ||
		d.Invocation != "" && !lowerHex(d.Invocation, 32) {
		return false
	}
	switch d.JournalState {
	case "ready":
		return len(d.Journal) <= HardeningServiceJournalLimit && utf8.ValidString(d.Journal)
	case "unavailable":
		return d.Journal == "" && !d.JournalTruncated
	default:
		return false
	}
}

func (a *Server) hardeningServiceDetail(w http.ResponseWriter, r *http.Request, user identity) {
	a.hostServiceDetail(w, r, user, "/v1/software/system-hardening/services/")
}

func (a *Server) hostServiceDetail(w http.ResponseWriter, r *http.Request, user identity, executorPath string) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(user.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "系统服务详情仅完整主机管理员可查看")
		return
	}
	unit := r.PathValue("unit")
	if !ValidHardeningServiceName(unit) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusBadRequest, "系统服务名称或请求参数无效")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 23*time.Second)
	defer cancel()
	var out HardeningServiceDetail
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodGet, executorPath+unit, nil, &out) != nil ||
		!out.ValidFor(unit) {
		fail(w, http.StatusConflict, "无法核对该系统服务的当前状态")
		return
	}
	current, err := a.Store.UserAccess(user.ID)
	if err != nil || current.Revision != access.Revision {
		fail(w, http.StatusForbidden, "系统服务查看权限已变化")
		return
	}
	send(w, http.StatusOK, out)
}
