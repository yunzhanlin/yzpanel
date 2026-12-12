//go:build linux

package executor

import (
	"context"
	"errors"
	"net/http"
	"runtime"
	"strings"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func decodePHPRuntimeInformation(release runtimecatalog.Release, version, modules string) (core.PHPRuntimeInfo, error) {
	out := core.PHPRuntimeInfo{
		ReleaseID: release.ID, Version: release.Version, Architecture: runtime.GOARCH, SAPI: "fpm-fcgi",
		PHPModules: []string{}, ZendModules: []string{}, ObservedAt: time.Now().UTC().Format(time.RFC3339),
	}
	header, _, _ := strings.Cut(strings.TrimSpace(version), "\n")
	versionPrefix := "PHP " + release.Version + " (fpm-fcgi)"
	if header != versionPrefix && !strings.HasPrefix(header, versionPrefix+" ") {
		return out, errors.New("PHP-FPM 程序版本与实际安装目录不一致")
	}
	switch {
	case strings.Contains(header, "(ZTS)"):
		out.ThreadSafety = "ZTS"
	case strings.Contains(header, "(NTS)"):
		out.ThreadSafety = "NTS"
	}
	var section *[]string
	for line := range strings.SplitSeq(modules, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case section == nil && line == "[PHP Modules]":
			section = &out.PHPModules
		case section == &out.PHPModules && line == "[Zend Modules]":
			section = &out.ZendModules
		case section != nil:
			*section = append(*section, line)
		case strings.HasPrefix(line, "Content-type: "):
		default:
			return out, errors.New("无法核对 PHP-FPM 模块列表")
		}
	}
	if section != &out.ZendModules || !out.Valid(release) {
		return out, errors.New("PHP-FPM 模块观察结果不完整")
	}
	return out, nil
}

func phpRuntimeInfoRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/php/runtime/{id}/configuration", servePHPRuntimeConfiguration)
	m.HandleFunc("GET /v1/php/runtime/{id}/ini-settings", servePHPRuntimeINISettings)
	m.HandleFunc("PUT /v1/php/runtime/{id}/ini-settings", servePHPRuntimeINISettings)
	m.HandleFunc("GET /v1/php/runtime/{id}/session-policy", servePHPSessionPolicy)
	m.HandleFunc("PUT /v1/php/runtime/{id}/session-policy", servePHPSessionPolicy)
	m.HandleFunc("GET /v1/php/runtime/{id}/request-defaults", servePHPRequestDefaults)
	m.HandleFunc("PUT /v1/php/runtime/{id}/request-defaults", servePHPRequestDefaults)
	m.HandleFunc("GET /v1/php/runtime/{id}/information", func(w http.ResponseWriter, r *http.Request) {
		release, ok := runtimecatalog.Find(r.PathValue("id"))
		if !ok || release.Family != "php" || r.URL.RawQuery != "" {
			respond(w, http.StatusBadRequest, map[string]string{"error": "PHP 运行时选择无效"})
			return
		}
		lock, err := runtimeUseLock()
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": "PHP 运行时状态正在变化"})
			return
		}
		defer lock.Close()
		if _, err := LoadRuntime(release.ID); err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": "PHP 已安装版本无法核对"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		version, err := RunCommand(ctx, release.FPM(), "-n", "-v")
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": "无法核对 PHP-FPM 程序版本"})
			return
		}
		modules, err := RunCommand(ctx, release.FPM(), "-n", "-m")
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": "无法读取 PHP-FPM 内置模块"})
			return
		}
		out, err := decodePHPRuntimeInformation(release, version, modules)
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		respond(w, http.StatusOK, out)
	})
}
