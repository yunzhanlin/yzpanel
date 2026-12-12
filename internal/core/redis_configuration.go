package core

import (
	"errors"
	"net/http"
	"time"

	"local/panel/internal/runtimecatalog"
)

type RedisConfiguration struct {
	InstanceID       string                  `json:"instance_id"`
	ReleaseID        string                  `json:"release_id"`
	PHPSessionSiteID string                  `json:"php_session_site_id,omitempty"`
	Port             int                     `json:"port"`
	Revision         string                  `json:"revision"`
	CheckedAt        time.Time               `json:"checked_at"`
	Configured       RedisCacheConfiguration `json:"configured"`
	Effective        *RedisLiveConfiguration `json:"effective,omitempty"`
}

type RedisCacheConfiguration struct {
	MaxMemoryBytes uint64 `json:"max_memory_bytes"`
	EvictionPolicy string `json:"eviction_policy"`
	AOFEnabled     bool   `json:"aof_enabled"`
}

type RedisLiveConfiguration struct {
	RedisCacheConfiguration
	MaxClients uint64 `json:"max_clients"`
}

type RedisCacheSettings struct {
	MaxMemoryMB    int    `json:"max_memory_mb"`
	EvictionPolicy string `json:"eviction_policy"`
}

func (settings RedisCacheSettings) Valid() bool {
	// Supported Redis 8.2 releases lack the least-recently-modified policies.
	return settings.MaxMemoryMB >= 32 && settings.MaxMemoryMB <= 16384 &&
		settings.EvictionPolicy != "allkeys-lrm" && settings.EvictionPolicy != "volatile-lrm" &&
		(RedisCacheConfiguration{EvictionPolicy: settings.EvictionPolicy}).Valid()
}

type RedisCacheSettingsRequest struct {
	ReleaseID        string `json:"release_id"`
	ExpectedRevision string `json:"expected_revision"`
	RedisCacheSettings
}

func (in RedisCacheSettingsRequest) Valid() bool {
	release, ok := runtimecatalog.Find(in.ReleaseID)
	return ok && release.Family == "redis" && validLowerSHA256(in.ExpectedRevision) && in.RedisCacheSettings.Valid()
}

func (c RedisCacheConfiguration) Valid() bool {
	switch c.EvictionPolicy {
	case "allkeys-lru", "allkeys-lfu", "allkeys-random", "allkeys-lrm", "volatile-lru", "volatile-lfu", "volatile-lrm", "volatile-ttl", "volatile-random", "noeviction":
		return c.MaxMemoryBytes <= 1<<53-1
	default:
		return false
	}
}

func (out RedisConfiguration) validFor(id string) bool {
	release, ok := runtimecatalog.Find(out.ReleaseID)
	return out.InstanceID == id && ok && release.Family == "redis" && (out.Revision == "" || validLowerSHA256(out.Revision)) && !out.CheckedAt.IsZero() &&
		(out.PHPSessionSiteID == "" && out.Port >= 16379 && out.Port <= 16999 || ValidID(out.PHPSessionSiteID) && out.Port == 0) && out.Configured.Valid() && out.Configured.MaxMemoryBytes >= 32<<20 &&
		(out.Effective == nil || out.Effective.Valid() && out.Effective.MaxClients > 0 && out.Effective.MaxClients <= 1<<53-1)
}

func (a *Server) redisConfiguration(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !redisCredentialsAccess(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "Redis 配置仅限无站点限制的数据库管理员查看")
		return
	}
	id := r.PathValue("id")
	if !ValidID(id) || r.URL.RawQuery != "" {
		fail(w, http.StatusBadRequest, "Redis 实例标识无效")
		return
	}
	var out RedisConfiguration
	path := "/v1/redis/instances/" + id + "/configuration"
	if a.Executor == nil {
		fail(w, http.StatusServiceUnavailable, "Redis 执行器暂不可用")
		return
	}
	if r.Method == http.MethodPost {
		var in RedisCacheSettingsRequest
		if !decode(w, r, &in) {
			return
		}
		if !in.Valid() {
			fail(w, http.StatusBadRequest, "Redis 参数范围无效")
			return
		}
		const action = "redis.configuration.cache"
		if err := a.Store.Audit(u.Username, action+".requested", id, in.ExpectedRevision); err != nil {
			fail(w, http.StatusServiceUnavailable, "无法记录 Redis 配置操作")
			return
		}
		current, err := a.Store.UserAccess(u.ID)
		if err != nil || current.Revision != access.Revision {
			fail(w, http.StatusForbidden, "Redis 配置权限已变化，请刷新")
			return
		}
		err = a.Executor.Call(r.Context(), http.MethodPost, path, in, &out)
		var rejected *ExecutorHTTPError
		if errors.As(err, &rejected) && rejected.Status == http.StatusConflict && rejected.Code == "redis_config_not_started" {
			_ = a.Store.Audit(u.Username, action, id, "not_started")
			fail(w, http.StatusConflict, rejected.Message)
			return
		}
		if err != nil || !out.validFor(id) || out.ReleaseID != in.ReleaseID || !validLowerSHA256(out.Revision) ||
			out.Configured.MaxMemoryBytes != uint64(in.MaxMemoryMB)<<20 || out.Configured.EvictionPolicy != in.EvictionPolicy {
			_ = a.Store.Audit(u.Username, action, id, "unverified")
			fail(w, http.StatusServiceUnavailable, "Redis 启动配置结果待核对，请重新读取")
			return
		}
		if err := a.Store.Audit(u.Username, action, id, out.Revision); err != nil {
			fail(w, http.StatusServiceUnavailable, "已读回 Redis 配置，审计结果写入失败，请刷新")
			return
		}
	} else if err := a.Executor.Call(r.Context(), http.MethodGet, path, nil, &out); err != nil {
		fail(w, http.StatusConflict, "当前实例的启动配置无法核对")
		return
	}
	if !out.validFor(id) {
		fail(w, http.StatusBadGateway, "Redis 配置与当前实例不一致")
		return
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision {
		fail(w, http.StatusForbidden, "Redis 配置读取权限已变化，请刷新")
		return
	}
	send(w, http.StatusOK, out)
}
