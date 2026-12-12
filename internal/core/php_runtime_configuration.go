package core

import (
	"net/http"
	"unicode/utf8"

	"local/panel/internal/runtimecatalog"
)

const PHPIniReadLimit = 128 << 10

type PHPRuntimeConfiguration struct {
	ReleaseID string `json:"release_id"`
	Path      string `json:"path"`
	Content   string `json:"content"`
	SHA256    string `json:"sha256"`
}

func (out PHPRuntimeConfiguration) ValidFor(release runtimecatalog.Release) bool {
	return release.Family == "php" && out.ReleaseID == release.ID &&
		out.Path == release.Prefix()+"/etc/php.ini" && out.Content != "" &&
		len(out.Content) <= PHPIniReadLimit && utf8.ValidString(out.Content) &&
		out.SHA256 == Hash(out.Content)
}

func (a *Server) phpRuntimeConfiguration(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "基础配置仅完整主机管理员可查看")
		return
	}
	release, ok := runtimecatalog.Find(r.PathValue("id"))
	if !ok || release.Family != "php" || r.URL.RawQuery != "" {
		fail(w, http.StatusNotFound, "未找到所选 PHP 运行时")
		return
	}
	var out PHPRuntimeConfiguration
	if a.Executor == nil || a.Executor.Call(r.Context(), http.MethodGet,
		"/v1/php/runtime/"+release.ID+"/configuration", nil, &out) != nil || !out.ValidFor(release) {
		fail(w, http.StatusConflict, "当前版本的 php.ini 无法核对")
		return
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision ||
		!fullAdministrator(current) || len(current.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "基础配置查看权限已变化")
		return
	}
	send(w, http.StatusOK, out)
}
