package core

import (
	"context"
	"net/http"
	"strings"
	"time"

	"local/panel/internal/runtimecatalog"
)

type PHPINIOptions struct {
	Timezone      string `json:"timezone"`
	DisplayErrors string `json:"display_errors"`
	ShortOpenTag  string `json:"short_open_tag,omitempty"`
	ExposePHP     string `json:"expose_php,omitempty"`
}

func (options PHPINIOptions) Valid() bool {
	switch options.DisplayErrors {
	case "inherit", "on", "off":
	default:
		return false
	}
	for _, value := range []string{options.ShortOpenTag, options.ExposePHP} {
		switch value {
		case "", "inherit", "on", "off":
		default:
			return false
		}
	}
	if options.Timezone == "" {
		return true
	}
	if !phpTimezone.MatchString(options.Timezone) ||
		(options.Timezone != "UTC" && !strings.Contains(options.Timezone, "/")) {
		return false
	}
	_, err := time.LoadLocation(options.Timezone)
	return err == nil
}

func (options PHPINIOptions) IniArgs() []string {
	var args []string
	if options.Timezone != "" {
		args = append(args, "-d", "date.timezone="+options.Timezone)
	}
	for _, directive := range []struct{ name, value string }{
		{"display_errors", options.DisplayErrors},
		{"short_open_tag", options.ShortOpenTag},
		{"expose_php", options.ExposePHP},
	} {
		switch directive.value {
		case "on":
			args = append(args, "-d", directive.name+"=1")
		case "off":
			args = append(args, "-d", directive.name+"=0")
		}
	}
	return args
}

// Earlier clients omit directives that were introduced after the original form.
func (options PHPINIOptions) WithPrevious(previous PHPINIOptions) PHPINIOptions {
	if options.ShortOpenTag == "" {
		options.ShortOpenTag = previous.ShortOpenTag
	}
	if options.ExposePHP == "" {
		options.ExposePHP = previous.ExposePHP
	}
	return options
}

type PHPRuntimeINISettings struct {
	ReleaseID string        `json:"release_id"`
	Revision  string        `json:"revision"`
	Options   PHPINIOptions `json:"options"`
}

func InheritedPHPRuntimeINISettings(release runtimecatalog.Release) PHPRuntimeINISettings {
	return PHPRuntimeINISettings{
		ReleaseID: release.ID, Revision: Hash("php-runtime-ini:" + release.ID),
		Options: PHPINIOptions{DisplayErrors: "inherit"},
	}
}

func (settings PHPRuntimeINISettings) ValidFor(release runtimecatalog.Release) bool {
	return PHP8Release(release) && settings.ReleaseID == release.ID &&
		lowerHex(settings.Revision, 64) && settings.Options.Valid()
}

type PHPRuntimeINIChange struct {
	ExpectedRevision string         `json:"expected_revision"`
	Options          *PHPINIOptions `json:"options"`
}

func (change PHPRuntimeINIChange) Valid() bool {
	return lowerHex(change.ExpectedRevision, 64) && change.Options != nil && change.Options.Valid()
}

func (a *Server) phpRuntimeINISettings(w http.ResponseWriter, r *http.Request, user identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(user.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "PHP 版本配置仅限完整主机管理员")
		return
	}
	release, ok := runtimecatalog.Find(r.PathValue("id"))
	if !ok || !PHP8Release(release) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusNotFound, "未找到所选 PHP 8 运行时")
		return
	}
	var input any
	var change PHPRuntimeINIChange
	if r.Method == http.MethodPut {
		if !decode(w, r, &change) {
			return
		}
		if !change.Valid() {
			fail(w, http.StatusBadRequest, "PHP 时区或启动选项无效")
			return
		}
		if err := a.Store.Audit(user.Username, "php.runtime-ini.requested", release.ID, change.ExpectedRevision); err != nil {
			fail(w, http.StatusServiceUnavailable, "无法记录 PHP 版本设置操作")
			return
		}
		input = change
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var out PHPRuntimeINISettings
	if a.Executor == nil || a.Executor.Call(ctx, r.Method,
		"/v1/php/runtime/"+release.ID+"/ini-settings", input, &out) != nil ||
		!out.ValidFor(release) || input != nil && out.Options != change.Options.WithPrevious(out.Options) {
		fail(w, http.StatusConflict, "无法核对 PHP 版本设置，请刷新后重试")
		return
	}
	current, err := a.Store.UserAccess(user.ID)
	if err != nil || !fullAdministrator(current) || len(current.SiteIDs) != 0 || current.Revision != access.Revision {
		fail(w, http.StatusForbidden, "PHP 版本配置权限已变化")
		return
	}
	if input != nil {
		if err := a.Store.Audit(user.Username, "php.runtime-ini.saved", release.ID, out.Revision); err != nil {
			fail(w, http.StatusServiceUnavailable, "设置已保存，请刷新后核对。审计记录写入失败")
			return
		}
	}
	send(w, http.StatusOK, out)
}
