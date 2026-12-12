package core

import (
	"context"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const OpenLiteSpeedConfigReadLimit = 128 << 10

type OpenLiteSpeedConfiguration struct {
	ProjectID string `json:"project_id"`
	Site      string `json:"site"`
	Path      string `json:"path"`
	Content   string `json:"content"`
	SHA256    string `json:"sha256"`
}

func (out OpenLiteSpeedConfiguration) ValidFor(id, site string) bool {
	if out.ProjectID != id || out.Site != site || len(out.Content) == 0 ||
		len(out.Content) > OpenLiteSpeedConfigReadLimit || !utf8.ValidString(out.Content) ||
		strings.ContainsRune(out.Content, 0) || out.SHA256 != Hash(out.Content) {
		return false
	}
	if site == "" {
		return out.Path == "httpd_config.conf"
	}
	parts := strings.Split(out.Path, "/")
	return len(parts) == 3 && parts[0] == "vhosts" && ValidOpenLiteSpeedConfigName(parts[1]) &&
		ValidOpenLiteSpeedConfigName(parts[2]) && strings.HasSuffix(parts[2], ".conf")
}

func (a *Server) openLiteSpeedConfiguration(w http.ResponseWriter, r *http.Request, user identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(user.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "原始配置仅完整主机管理员可查看")
		return
	}
	id := r.PathValue("id")
	site, valid := OpenLiteSpeedSiteSelection(r)
	if !ValidID(id) || !valid {
		fail(w, http.StatusBadRequest, "OpenLiteSpeed 项目标识或网站名称无效")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 28*time.Second)
	defer cancel()
	path := "/v1/docker/projects/" + id + "/openlitespeed-configuration"
	if site != "" {
		path += "?site=" + site
	}
	var out OpenLiteSpeedConfiguration
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodGet, path, nil, &out) != nil || !out.ValidFor(id, site) {
		fail(w, http.StatusConflict, "当前 OpenLiteSpeed 原始配置无法核对")
		return
	}
	current, err := a.Store.UserAccess(user.ID)
	if err != nil || current.Revision != access.Revision || !fullAdministrator(current) || len(current.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "原始配置查看权限已变化")
		return
	}
	send(w, http.StatusOK, out)
}
