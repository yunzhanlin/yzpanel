//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"

	"golang.org/x/sys/unix"
)

const redisStartupEvictionPolicy = "allkeys-lru"
const redisStartupAppendOnly = "yes"

func redisConfiguredCache(instance core.RedisInstance) core.RedisCacheConfiguration {
	policy := redisStartupEvictionPolicy
	if instance.PHPSessionSiteID != "" {
		policy = "noeviction"
	}
	return core.RedisCacheConfiguration{
		MaxMemoryBytes: uint64(instance.MaxMemoryMB) << 20,
		EvictionPolicy: policy,
		AOFEnabled:     redisStartupAppendOnly == "yes",
	}
}

func redisLiveCache(instance core.RedisInstance, raw string) (*core.RedisLiveConfiguration, error) {
	release, ok := runtimecatalog.Find(instance.ReleaseID)
	if !ok {
		return nil, errors.New("Redis 版本无法核对")
	}
	fields := map[string]string{
		"redis_version": "", "tcp_port": "", "maxmemory": "", "maxmemory_policy": "", "maxclients": "", "aof_enabled": "",
	}
	for line := range strings.SplitSeq(raw, "\n") {
		name, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if previous, tracked := fields[name]; found && tracked {
			if previous != "" || value == "" {
				return nil, errors.New("Redis 样本字段不唯一")
			}
			fields[name] = value
		}
	}
	maxMemory, memoryErr := strconv.ParseUint(fields["maxmemory"], 10, 53)
	maxClients, clientsErr := strconv.ParseUint(fields["maxclients"], 10, 53)
	aof := fields["aof_enabled"]
	out := &core.RedisLiveConfiguration{
		RedisCacheConfiguration: core.RedisCacheConfiguration{
			MaxMemoryBytes: maxMemory,
			EvictionPolicy: fields["maxmemory_policy"],
			AOFEnabled:     aof == "1",
		},
		MaxClients: maxClients,
	}
	if fields["redis_version"] != release.Version || fields["tcp_port"] != strconv.Itoa(instance.Port) ||
		memoryErr != nil || clientsErr != nil || maxClients == 0 || aof != "0" && aof != "1" || !out.Valid() {
		return nil, errors.New("Redis 样本身份或配置无法核对")
	}
	return out, nil
}

const redisCacheSettingsMarker = "# panel redis cache settings v1\n"

func parseRedisCacheConfig(instance core.RedisInstance, secret redisAuthSecret, raw []byte) (core.RedisCacheConfiguration, error) {
	original := redisInstanceConfig(instance, secret)
	if bytes.Equal(raw, []byte(original)) {
		return redisConfiguredCache(instance), nil
	}
	if bytes.Equal(raw, []byte(redisLegacyAOFConfig(original))) {
		return core.RedisCacheConfiguration{}, errRedisAOFReplayUpgrade
	}
	_, settings, marker := strings.Cut(string(raw), "\n"+redisCacheSettingsMarker)
	if marker {
		memoryLine, tail, _ := strings.Cut(settings, "\n")
		policyLine, _, _ := strings.Cut(tail, "\n")
		memory, hasMemory := strings.CutPrefix(memoryLine, "maxmemory ")
		memory, hasUnit := strings.CutSuffix(memory, "mb")
		mb, err := strconv.Atoi(memory)
		policy, hasPolicy := strings.CutPrefix(policyLine, "maxmemory-policy ")
		tuning := core.RedisCacheSettings{MaxMemoryMB: mb, EvictionPolicy: policy}
		if hasMemory && hasUnit && hasPolicy && err == nil && tuning.Valid() {
			cache := core.RedisCacheConfiguration{MaxMemoryBytes: uint64(mb) << 20, EvictionPolicy: policy, AOFEnabled: true}
			if bytes.Equal(raw, []byte(redisInstanceConfigWithCache(instance, secret, cache, true))) {
				return cache, nil
			}
		}
	}
	return core.RedisCacheConfiguration{}, errors.New("Redis ACL 配置与实例凭据或受管设置不一致")
}

func verifiedRedisCacheConfig(dir int, instance core.RedisInstance) (core.RedisCacheConfiguration, []byte, unix.Stat_t, error) {
	secret, err := readRedisAuth(instance)
	if err != nil {
		return core.RedisCacheConfiguration{}, nil, unix.Stat_t{}, err
	}
	defer func() { secret.AdminPassword = ""; secret.AppPassword = "" }()
	raw, info, err := redisAOFReadAt(dir, "redis.conf", 0640, nil)
	if err != nil {
		return core.RedisCacheConfiguration{}, nil, info, err
	}
	out, err := parseRedisCacheConfig(instance, secret, raw)
	return out, raw, info, err
}

func redisConfigurationReport(ctx context.Context, instance core.RedisInstance, dir int) (core.RedisConfiguration, error) {
	config, raw, info, err := verifiedRedisCacheConfig(dir, instance)
	if err != nil {
		return core.RedisConfiguration{}, err
	}
	out := core.RedisConfiguration{
		InstanceID: instance.ID, ReleaseID: instance.ReleaseID, Port: instance.Port, PHPSessionSiteID: instance.PHPSessionSiteID,
		Configured: config, Revision: core.Hash(string(raw)),
	}
	if raw, err := redisInfoText(ctx, instance, "INFO"); err == nil {
		out.Effective, _ = redisLiveCache(instance, raw)
	}
	current, err := readRedis(instance.ID)
	if err != nil || current.ReleaseID != instance.ReleaseID || current.CreatedAt != instance.CreatedAt ||
		current.Port != instance.Port || current.PHPSessionSiteID != instance.PHPSessionSiteID || current.MaxMemoryMB != instance.MaxMemoryMB || current.AuthMode != instance.AuthMode {
		return core.RedisConfiguration{}, errors.New("Redis 实例在核对过程中变化，请重新读取")
	}
	_, currentRaw, currentInfo, err := verifiedRedisCacheConfig(dir, current)
	if err != nil || !redisAOFStatEqual(info, currentInfo) || !bytes.Equal(raw, currentRaw) {
		return core.RedisConfiguration{}, errors.New("Redis 配置在核对过程中变化，请重新读取")
	}
	out.CheckedAt = time.Now().UTC()
	return out, nil
}

func redisConfigurationRoutes(m *http.ServeMux) {
	handle := func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		changing := r.Method == http.MethodPost
		if !core.ValidID(id) || r.URL.RawQuery != "" {
			respond(w, http.StatusBadRequest, map[string]string{"error": "Redis 实例标识无效"})
			return
		}
		refuse := func(reason string) {
			respond(w, http.StatusConflict, map[string]string{"error": reason, "code": "redis_config_not_started"})
		}
		unverified := func() {
			respond(w, http.StatusServiceUnavailable, map[string]string{"error": "Redis 启动配置结果待核对，请重新读取"})
		}
		var in core.RedisCacheSettingsRequest
		if changing {
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			if !readJSON(w, r, &in) {
				return
			}
			if !in.Valid() {
				respond(w, http.StatusBadRequest, map[string]string{"error": "Redis 参数范围无效"})
				return
			}
		}
		instance, err := readRedis(id)
		if changing && instance.PHPSessionSiteID != "" && in.EvictionPolicy != "noeviction" {
			refuse("PHP 会话专用 Redis 须使用不淘汰策略")
			return
		}
		if err != nil || instance.AuthMode != core.RedisACLAuthMode || changing && instance.ReleaseID != in.ReleaseID {
			refuse("当前 Redis 实例的启动配置无法核对")
			return
		}
		dir, err := openRedisConfigDirectory(redisConfig(id))
		if err != nil {
			refuse("当前 Redis 实例的配置目录无法核对")
			return
		}
		defer unix.Close(dir)
		if changing {
			if err := unix.Flock(dir, unix.LOCK_EX|unix.LOCK_NB); err != nil {
				refuse("该 Redis 实例的配置正被修改，请稍后重试")
				return
			}
			defer unix.Flock(dir, unix.LOCK_UN)
			before, original, info, err := verifiedRedisCacheConfig(dir, instance)
			if err != nil || core.Hash(string(original)) != in.ExpectedRevision || r.Context().Err() != nil {
				refuse("Redis 配置已变化，请刷新后重试")
				return
			}
			next := core.RedisCacheConfiguration{MaxMemoryBytes: uint64(in.MaxMemoryMB) << 20, EvictionPolicy: in.EvictionPolicy, AOFEnabled: before.AOFEnabled}
			if next != before {
				secret, err := readRedisAuth(instance)
				if err != nil {
					refuse("当前 Redis 实例的凭据记录无法核对")
					return
				}
				proposed := []byte(redisInstanceConfigWithCache(instance, secret, next, next != redisConfiguredCache(instance)))
				secret.AdminPassword, secret.AppPassword = "", ""
				if err := replaceRedisConfig(dir, info, original, proposed); err != nil {
					unverified()
					return
				}
			}
		}
		out, err := redisConfigurationReport(r.Context(), instance, dir)
		if err != nil {
			if changing {
				unverified()
			} else {
				refuse("当前 Redis 实例的启动配置无法核对")
			}
			return
		}
		respond(w, http.StatusOK, out)
	}
	m.HandleFunc("GET /v1/redis/instances/{id}/configuration", handle)
	m.HandleFunc("POST /v1/redis/instances/{id}/configuration", handle)
}
