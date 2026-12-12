//go:build linux

package executor

import (
	"encoding/binary"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestPHPSessionRedisOnlySocketAndOneWebsite(t *testing.T) {
	redisID, siteID := core.ID(), core.ID()
	instance := core.RedisInstance{ID: redisID, PHPSessionSiteID: siteID, Name: "Session test", ReleaseID: "redis-8.2.11",
		Port: 0, MaxMemoryMB: 32, CreatedAt: core.Now(), AuthMode: core.RedisACLAuthMode}
	if err := core.ValidateRedisInstance(instance); err != nil {
		t.Fatal(err)
	}
	secret, err := newRedisAuthSecret(instance)
	if err != nil {
		t.Fatal(err)
	}
	config := redisInstanceConfig(instance, secret)
	if !strings.Contains(config, "\nport 0\n") || !strings.Contains(config, "\nuser default reset on nopass ") ||
		!strings.Contains(config, "\nmaxmemory-policy noeviction\n") || strings.Contains(config, secret.AdminPassword) ||
		strings.Contains(config, secret.AppPassword) {
		t.Fatal("website session instance escaped its socket-only contract")
	}
	instance.PHPSessionSiteID = core.ID()
	if secret.valid(instance) {
		t.Fatal("Redis credentials retained authority after changing the site")
	}
	instance.Port = 16379
	if core.ValidateRedisInstance(instance) == nil {
		t.Fatal("accepted a TCP port on an instance with anonymous Unix sessions")
	}
	acl := phpSessionRedisDirectoryACL(1051)
	if len(acl) != 44 || binary.LittleEndian.Uint32(acl) != 2 ||
		binary.LittleEndian.Uint16(acl[12:14]) != 2 || binary.LittleEndian.Uint16(acl[14:16]) != 1 ||
		binary.LittleEndian.Uint32(acl[16:20]) != 1051 || binary.LittleEndian.Uint16(acl[38:40]) != 0 {
		t.Fatal("expected a single named website uid with traverse-only access")
	}
}

func TestPHPSessionRedisLockHasAnExpiryEvenWithUnlimitedPHP(t *testing.T) {
	instance := core.ID()
	settings := core.DefaultPHPSettings()
	settings.Extensions = []string{"redis-6.3.0"}
	settings.RedisSessionInstance = &instance
	site := core.Site{ID: core.ID(), PHPVersionID: "php-8.5.13", Settings: core.SiteSettings{PHP: &settings}}
	for maxTime, expiry := range map[int]string{0: "60", 60: "65", 3600: "3605"} {
		settings.MaxExecutionSeconds = maxTime
		raw := phpPoolConfiguration(site, "/srv/panel/sites/"+site.ID)
		if !strings.Contains(raw, "php_admin_value[redis.session.lock_expire] = "+expiry+"\n") {
			t.Fatalf("invalid Redis session lock expiry for a PHP run limit of %v", maxTime)
		}
	}
}
