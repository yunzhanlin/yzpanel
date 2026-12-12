package core

import (
	"net/http"
	"regexp"
	"time"

	"local/panel/internal/runtimecatalog"
)

type PHPRuntimeInfo struct {
	ReleaseID    string   `json:"release_id"`
	Version      string   `json:"version"`
	Architecture string   `json:"architecture"`
	SAPI         string   `json:"sapi"`
	ThreadSafety string   `json:"thread_safety,omitempty"`
	PHPModules   []string `json:"php_modules"`
	ZendModules  []string `json:"zend_modules"`
	ObservedAt   string   `json:"observed_at"`
}

var phpRuntimeModuleName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$`)

func (out PHPRuntimeInfo) Valid(release runtimecatalog.Release) bool {
	if release.Family != "php" || out.ReleaseID != release.ID || out.Version != release.Version ||
		out.SAPI != "fpm-fcgi" || out.ThreadSafety != "" && out.ThreadSafety != "NTS" && out.ThreadSafety != "ZTS" ||
		out.Architecture != "amd64" && out.Architecture != "arm64" || len(out.PHPModules) == 0 ||
		len(out.PHPModules)+len(out.ZendModules) > 192 || out.ZendModules == nil {
		return false
	}
	for _, section := range [][]string{out.PHPModules, out.ZendModules} {
		seen := map[string]bool{}
		for _, name := range section {
			if !phpRuntimeModuleName.MatchString(name) || seen[name] {
				return false
			}
			seen[name] = true
		}
	}
	_, err := time.Parse(time.RFC3339, out.ObservedAt)
	return err == nil
}

func (a *Server) phpRuntimeInformation(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	release, ok := runtimecatalog.Find(r.PathValue("id"))
	if !ok || release.Family != "php" || r.URL.RawQuery != "" {
		fail(w, http.StatusNotFound, "未找到所选 PHP 运行时")
		return
	}
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !containsMenu(access.MenuIDs, "runtimes") {
		fail(w, http.StatusForbidden, "PHP 运行时信息需要应用商店授权")
		return
	}
	var out PHPRuntimeInfo
	if a.Executor == nil || a.Executor.Call(r.Context(), http.MethodGet, "/v1/php/runtime/"+release.ID+"/information", nil, &out) != nil ||
		!out.Valid(release) {
		fail(w, http.StatusConflict, "当前 PHP-FPM 程序或内置模块无法核对")
		return
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision {
		fail(w, http.StatusForbidden, "PHP 运行时查看权限已变化")
		return
	}
	send(w, http.StatusOK, out)
}
