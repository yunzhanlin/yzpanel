package core

import (
	"context"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const OpenLiteSpeedLogReadLimit = 32 << 10

type OpenLiteSpeedSiteLog struct {
	ProjectID string `json:"project_id"`
	Site      string `json:"site"`
	Kind      string `json:"kind"`
	State     string `json:"state"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated"`
}

func OpenLiteSpeedLogSelection(r *http.Request) (site, kind string, valid bool) {
	site, valid = OpenLiteSpeedSiteSelection(r)
	kind = r.PathValue("kind")
	return site, kind, valid && site != "" && (kind == "access" || kind == "error")
}

func (log OpenLiteSpeedSiteLog) ValidFor(project, site, kind string) bool {
	if log.ProjectID != project || log.Site != site || log.Kind != kind ||
		len(log.Content) > OpenLiteSpeedLogReadLimit || !utf8.ValidString(log.Content) || strings.ContainsRune(log.Content, 0) {
		return false
	}
	switch log.State {
	case "ready":
		return true
	case "inherited", "pending":
		return log.Content == "" && !log.Truncated
	default:
		return false
	}
}

func (a *Server) openLiteSpeedSiteLog(w http.ResponseWriter, r *http.Request, user identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(user.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "OpenLiteSpeed 站点日志仅完整主机管理员可查看")
		return
	}
	id := r.PathValue("id")
	site, kind, valid := OpenLiteSpeedLogSelection(r)
	if !ValidID(id) || !valid {
		fail(w, http.StatusBadRequest, "OpenLiteSpeed 项目、网站或日志类型无效")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 27*time.Second)
	defer cancel()
	var out OpenLiteSpeedSiteLog
	path := "/v1/docker/projects/" + id + "/openlitespeed-logs/" + kind + "?site=" + site
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodGet, path, nil, &out) != nil || !out.ValidFor(id, site, kind) {
		fail(w, http.StatusConflict, "无法核对所选站点的实际日志")
		return
	}
	current, err := a.Store.UserAccess(user.ID)
	if err != nil || current.Revision != access.Revision || !fullAdministrator(current) || len(current.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "站点日志查看权限已变化")
		return
	}
	send(w, http.StatusOK, out)
}
