package core

import (
	"context"
	"net/http"
	"strings"
	"time"

	"local/panel/internal/runtimecatalog"
)

type PHPSessionPolicy struct {
	ReleaseID       string `json:"release_id"`
	Revision        string `json:"revision"`
	LifetimeSeconds int    `json:"lifetime_seconds"`
	// -1 uses the vendor's settings. An explicit percentage also sets the
	// divisor to 100 so the result is independent of the installed defaults.
	CollectionPct int `json:"collection_percent"`
}

type PHPSessionPolicyChange struct {
	ExpectedRevision string `json:"expected_revision"`
	LifetimeSeconds  int    `json:"lifetime_seconds"`
	CollectionPct    int    `json:"collection_percent"`
}

func PHP8Release(r runtimecatalog.Release) bool {
	return r.Family == "php" && strings.HasPrefix(r.Version, "8.")
}

func ValidPHPSessionPolicyValues(seconds, percent int) bool {
	return seconds >= 0 && seconds <= 2592000 && percent >= -1 && percent <= 100
}

func DefaultPHPSessionPolicy(r runtimecatalog.Release) PHPSessionPolicy {
	return PHPSessionPolicy{ReleaseID: r.ID, Revision: Hash("php-session-default:" + r.ID), CollectionPct: -1}
}

func (p PHPSessionPolicy) ValidFor(r runtimecatalog.Release) bool {
	return PHP8Release(r) && p.ReleaseID == r.ID && lowerHex(p.Revision, 64) &&
		ValidPHPSessionPolicyValues(p.LifetimeSeconds, p.CollectionPct)
}

func (p PHPSessionPolicyChange) Valid() bool {
	return lowerHex(p.ExpectedRevision, 64) && ValidPHPSessionPolicyValues(p.LifetimeSeconds, p.CollectionPct)
}

func (a *Server) phpSessionPolicy(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "PHP 版本会话设置仅完整主机管理员可操作")
		return
	}
	release, ok := runtimecatalog.Find(r.PathValue("id"))
	if !ok || !PHP8Release(release) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusNotFound, "未找到所选 PHP 8 运行时")
		return
	}
	var change PHPSessionPolicyChange
	var input any
	if r.Method == http.MethodPut {
		if !decode(w, r, &change) {
			return
		}
		if !change.Valid() {
			fail(w, http.StatusBadRequest, "PHP 会话清理阈值或概率无效")
			return
		}
		if err := a.Store.Audit(u.Username, "php.session-policy.requested", release.ID, change.ExpectedRevision); err != nil {
			fail(w, http.StatusServiceUnavailable, "无法保存 PHP 会话设置操作记录")
			return
		}
		input = change
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var out PHPSessionPolicy
	if a.Executor == nil || a.Executor.Call(ctx, r.Method, "/v1/php/runtime/"+release.ID+"/session-policy", input, &out) != nil ||
		!out.ValidFor(release) || input != nil && (out.LifetimeSeconds != change.LifetimeSeconds || out.CollectionPct != change.CollectionPct) {
		fail(w, http.StatusConflict, "未能核对 PHP 会话设置，请刷新当前版本后重试")
		return
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision || !fullAdministrator(current) || len(current.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "PHP 会话设置权限已变化")
		return
	}
	if input != nil {
		if err := a.Store.Audit(u.Username, "php.session-policy.saved", release.ID, out.Revision); err != nil {
			fail(w, http.StatusServiceUnavailable, "设置已保存，请刷新后核对。审计记录写入失败")
			return
		}
	}
	send(w, http.StatusOK, out)
}
