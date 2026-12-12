package core

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"time"

	"local/panel/internal/runtimecatalog"
)

type PHPRequestLimits struct {
	MemoryMB            *int     `json:"memory_mb,omitempty"`
	UploadMB            *int     `json:"upload_mb,omitempty"`
	PostMB              *int     `json:"post_mb,omitempty"`
	MaxFileUploads      *int     `json:"max_file_uploads,omitempty"`
	MaxExecutionSeconds *int     `json:"max_execution_seconds,omitempty"`
	MaxInputTimeSeconds *int     `json:"max_input_time_seconds,omitempty"`
	MaxInputVariables   *int     `json:"max_input_variables,omitempty"`
	DisabledFunctions   []string `json:"disabled_functions,omitempty"`
}

func (l PHPRequestLimits) Valid() bool {
	inRange := func(value *int, min, max int) bool {
		return value == nil || min <= *value && *value <= max
	}
	return inRange(l.MemoryMB, 32, 2048) && inRange(l.UploadMB, 1, 512) && inRange(l.PostMB, 1, 512) &&
		(l.PostMB == nil || l.MemoryMB == nil || *l.PostMB <= *l.MemoryMB) &&
		(l.UploadMB == nil) == (l.PostMB == nil) &&
		(l.UploadMB == nil || *l.UploadMB <= *l.PostMB) &&
		inRange(l.MaxFileUploads, 1, 1024) && inRange(l.MaxExecutionSeconds, 0, 3600) &&
		inRange(l.MaxInputTimeSeconds, -1, 3600) && inRange(l.MaxInputVariables, 1, 100000) &&
		validatePHPDisabledFunctions(l.DisabledFunctions) == nil
}

func (l PHPRequestLimits) IniArgs() []string {
	var args []string
	for _, field := range []struct {
		key, suffix string
		value       *int
	}{
		{"memory_limit", "M", l.MemoryMB},
		{"upload_max_filesize", "M", l.UploadMB},
		{"post_max_size", "M", l.PostMB},
		{"max_file_uploads", "", l.MaxFileUploads},
		{"max_execution_time", "", l.MaxExecutionSeconds},
		{"max_input_time", "", l.MaxInputTimeSeconds},
		{"max_input_vars", "", l.MaxInputVariables},
	} {
		if field.value != nil {
			args = append(args, "-d", field.key+"="+strconv.Itoa(*field.value)+field.suffix)
		}
	}
	return args
}

func (l PHPRequestLimits) Equal(other PHPRequestLimits) bool {
	return slices.Equal(l.IniArgs(), other.IniArgs()) && slices.Equal(l.DisabledFunctions, other.DisabledFunctions)
}

type PHPRequestDefaults struct {
	ReleaseID string           `json:"release_id"`
	Revision  string           `json:"revision"`
	Limits    PHPRequestLimits `json:"limits"`
}

func InheritedPHPRequestDefaults(release runtimecatalog.Release) PHPRequestDefaults {
	return PHPRequestDefaults{ReleaseID: release.ID, Revision: Hash("php-request-defaults:" + release.ID)}
}

func (p PHPRequestDefaults) ValidFor(release runtimecatalog.Release) bool {
	return PHP8Release(release) && p.ReleaseID == release.ID && lowerHex(p.Revision, 64) && p.Limits.Valid()
}

type PHPRequestDefaultsChange struct {
	ExpectedRevision string            `json:"expected_revision"`
	Limits           *PHPRequestLimits `json:"limits"`
}

func (c PHPRequestDefaultsChange) Valid() bool {
	return lowerHex(c.ExpectedRevision, 64) && c.Limits != nil && c.Limits.Valid()
}

func (a *Server) phpRequestDefaults(w http.ResponseWriter, r *http.Request, user identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(user.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "PHP 版本请求限制仅完整主机管理员可管理")
		return
	}
	release, ok := runtimecatalog.Find(r.PathValue("id"))
	if !ok || !PHP8Release(release) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusNotFound, "未找到所选 PHP 8 运行时")
		return
	}
	var change PHPRequestDefaultsChange
	var input any
	if r.Method == http.MethodPut {
		if !decode(w, r, &change) {
			return
		}
		if !change.Valid() {
			fail(w, http.StatusBadRequest, "PHP 版本默认设置无效")
			return
		}
		if err := a.Store.Audit(user.Username, "php.request-defaults.requested", release.ID, change.ExpectedRevision); err != nil {
			fail(w, http.StatusServiceUnavailable, "无法写入 PHP 请求限制操作记录")
			return
		}
		input = change
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var result PHPRequestDefaults
	if a.Executor == nil || a.Executor.Call(ctx, r.Method, "/v1/php/runtime/"+release.ID+"/request-defaults", input, &result) != nil ||
		!result.ValidFor(release) || input != nil && !change.Limits.Equal(result.Limits) {
		fail(w, http.StatusConflict, "无法核对 PHP 版本的请求限制，请刷新后重试")
		return
	}
	current, err := a.Store.UserAccess(user.ID)
	if err != nil || current.Revision != access.Revision || !fullAdministrator(current) || len(current.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "PHP 版本请求限制权限已变化")
		return
	}
	if input != nil {
		if err := a.Store.Audit(user.Username, "php.request-defaults.saved", release.ID, result.Revision); err != nil {
			fail(w, http.StatusServiceUnavailable, "设置已保存，请刷新后核对。审计记录写入失败")
			return
		}
	}
	send(w, http.StatusOK, result)
}
