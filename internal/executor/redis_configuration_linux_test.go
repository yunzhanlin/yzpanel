//go:build linux

package executor

import (
	"errors"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestRedisConfigurationAcceptsOnlyCompleteMatchingINFO(t *testing.T) {
	instance := core.RedisInstance{ReleaseID: "redis-8.2.10", Port: 16379, MaxMemoryMB: 32}
	raw := "redis_version:8.2.10\r\ntcp_port:16379\r\nmaxmemory:0\r\nmaxmemory_policy:noeviction\r\nmaxclients:10000\r\naof_enabled:0\r\n"
	result, err := redisLiveCache(instance, raw)
	if err != nil || result.MaxMemoryBytes != 0 || result.EvictionPolicy != "noeviction" || result.AOFEnabled || result.MaxClients != 10000 {
		t.Fatal("valid native settings did not survive parsing", result, err)
	}
	for _, rejected := range []string{
		strings.Replace(raw, "16379", "16380", 1),
		strings.Replace(raw, "8.2.10", "8.2.100", 1),
		strings.Replace(raw, "noeviction", "", 1),
		strings.Replace(raw, "maxclients:10000\r\n", "", 1),
		raw + "maxmemory:1\r\n",
	} {
		if _, err := redisLiveCache(instance, rejected); err == nil {
			t.Fatal("incomplete or foreign native settings accepted")
		}
	}
}

func TestRedisManagedCacheConfigPreservesACLAndAOF(t *testing.T) {
	instance := core.RedisInstance{
		ID: strings.Repeat("a", 32), Name: "Cache", ReleaseID: "redis-8.2.11",
		Port: 16379, MaxMemoryMB: 32, AuthMode: core.RedisACLAuthMode,
	}
	secret, err := newRedisAuthSecret(instance)
	if err != nil {
		t.Fatal(err)
	}
	prior := redisInstanceConfig(instance, secret)
	startup, err := parseRedisCacheConfig(instance, secret, []byte(prior))
	if err != nil || startup != redisConfiguredCache(instance) {
		t.Fatal("original managed configuration changed", err)
	}
	_, err = parseRedisCacheConfig(instance, secret, []byte(redisLegacyAOFConfig(prior)))
	if !errors.Is(err, errRedisAOFReplayUpgrade) {
		t.Fatal("legacy AOF repair path lost", err)
	}
	want := core.RedisCacheConfiguration{MaxMemoryBytes: 64 << 20, EvictionPolicy: "noeviction", AOFEnabled: true}
	current := redisInstanceConfigWithCache(instance, secret, want, true)
	got, err := parseRedisCacheConfig(instance, secret, []byte(current))
	if err != nil || got != want {
		t.Fatal("saved settings did not read back", err)
	}
	for _, attempt := range []string{
		strings.Replace(current, "bind 127.0.0.1", "bind 0.0.0.0", 1),
		strings.Replace(current, "appendonly yes", "appendonly no", 1),
		strings.Replace(current, "maxmemory-policy noeviction", "maxmemory-policy allkeys-lrm", 1),
		current + "appendonly yes\n",
	} {
		if _, err := parseRedisCacheConfig(instance, secret, []byte(attempt)); err == nil {
			t.Fatal("modified non-cache setting or unsupported cache policy accepted")
		}
	}
}
