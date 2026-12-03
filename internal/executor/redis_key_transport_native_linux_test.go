//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"flag"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

var redisKeyNativeOwnedID = flag.String("redis-key-native-owned-id", "", "explicit existing C808 owned QA instance; never production")

// The ordinary package suite does not mutate a Redis service. Explicit native
// qualification uses only a named, newly created QA instance on the fixed port.
func TestRedisKeyTransportNativeOwnedInstance(t *testing.T) {
	if *redisKeyNativeOwnedID == "" {
		return
	}
	if os.Geteuid() != 0 {
		t.Fatal("native qualification requires Root")
	}
	raw, err := os.ReadFile(filepath.Join(redisConfig(*redisKeyNativeOwnedID), "instance.json"))
	if err != nil {
		t.Fatal(err)
	}
	var instance core.RedisInstance
	if json.Unmarshal(raw, &instance) != nil || core.ValidateRedisInstance(instance) != nil || instance.ID != *redisKeyNativeOwnedID || instance.ReleaseID != "redis-8.2.11" || instance.Port != 16479 || instance.AuthMode != core.RedisACLAuthMode {
		t.Fatal("refused unowned native instance")
	}
	names := map[string]string{"arm64": "C808 Redis ARM r266", "amd64": "C808 Redis AMD r269"}
	if instance.Name != names[runtime.GOARCH] {
		t.Fatal("refused original/non-QA instance")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	prefix := "c808:r275:" + runtime.GOARCH + ":"
	key := prefix + "string"
	hash := prefix + "hash"
	// Atomic, exclusive seed preserves every existing key and never reruns a seed.
	seed := `for i=1,#KEYS do if redis.call('EXISTS',KEYS[i])==1 then return 0 end end; redis.call('SET',KEYS[1],'initial text','EX',86400); redis.call('HSET',KEYS[2],'field','initial field'); redis.call('RPUSH',KEYS[3],'one','two'); redis.call('SADD',KEYS[4],'one','two'); redis.call('ZADD',KEYS[5],1,'one',2,'two'); for i=2,#KEYS do redis.call('EXPIRE',KEYS[i],86400) end; return 1`
	var seeded int
	if err := redisSecureJSON(ctx, instance, 0, &seeded, "EVAL", seed, "5", key, hash, prefix+"list", prefix+"set", prefix+"zset"); err != nil || seeded != 1 {
		t.Fatal("exclusive native seed failed", err)
	}
	t.Run("authenticated_SCAN_finds_real_keys", func(t *testing.T) {
		cursor := "0"
		seen := map[string]bool{}
		for i := 0; i < 32; i++ {
			var scan []json.RawMessage
			if err := redisCLIJSON(ctx, instance, 0, &scan, "SCAN", cursor, "MATCH", prefix+"*", "COUNT", "50"); err != nil {
				t.Fatal(err)
			}
			page, err := parseRedisScan(scan, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range page.Keys {
				seen[k] = true
			}
			cursor = page.Cursor
			if cursor == "0" {
				break
			}
		}
		if len(seen) != 5 || !seen[key] || !seen[hash] {
			t.Fatal("real native scan incomplete")
		}
	})
	readText := func(k, kind string, field ...string) string {
		t.Helper()
		args := append([]string{"EVAL", redisHexReadScript, "1", k, kind}, field...)
		var v []string
		if err := redisCLIJSON(ctx, instance, 0, &v, args...); err != nil {
			t.Fatal(err)
		}
		out, status := decodeRedisTextHex(v)
		if status != "ok" {
			t.Fatal("native text decode", status)
		}
		return out
	}
	input := func(script, k string, payload any, want string) {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		if err = redisCLIJSONInput(ctx, instance, 0, body, &got, "EVAL", script, "1", k); err != nil || got != want {
			t.Fatal("native input command result", got, err)
		}
	}
	t.Run("text_CAS_UTF8_stale_write_and_TTL_preservation", func(t *testing.T) {
		if readText(key, "string") != "initial text" {
			t.Fatal("initial content mismatch")
		}
		input(redisTextUpdateScript, key, map[string]string{"old": "initial text", "value": "网页实装 ✓\nline 2"}, "updated")
		input(redisTextUpdateScript, key, map[string]string{"old": "initial text", "value": "must not overwrite"}, "changed")
		if readText(key, "string") != "网页实装 ✓\nline 2" {
			t.Fatal("stale native update changed content")
		}
		var ttl int64
		if err := redisCLIJSON(ctx, instance, 0, &ttl, "TTL", key); err != nil || ttl <= 86000 {
			t.Fatal("TTL not retained", err)
		}
	})
	t.Run("typed_preview_and_wrong_type_refusal", func(t *testing.T) {
		for _, kind := range []string{"list", "set", "zset", "hash"} {
			var v []string
			if err := redisCLIJSON(ctx, instance, 0, &v, "EVAL", redisStructuredPreviewScript, "1", prefix+kind); err != nil {
				t.Fatal(err)
			}
			got, err := parseRedisStructuredPreview(v, 0, prefix+kind)
			if err != nil || got.Kind != kind || got.Total < 1 || len(got.Items) == 0 {
				t.Fatal("typed preview failed", kind, err)
			}
		}
		input(redisTextUpdateScript, hash, map[string]string{"old": "initial field", "value": "wrong type"}, "wrong-type")
	})
	t.Run("hash_field_read_edit_add_delete_and_stale_CAS", func(t *testing.T) {
		if readText(hash, "hash", "field") != "initial field" {
			t.Fatal("initial hash mismatch")
		}
		input(redisHashFieldUpdateScript, hash, map[string]string{"field": "field", "old": "initial field", "value": "中文字段 ✓"}, "updated")
		input(redisHashFieldUpdateScript, hash, map[string]string{"field": "field", "old": "initial field", "value": "must not overwrite"}, "changed")
		if readText(hash, "hash", "field") != "中文字段 ✓" {
			t.Fatal("hash CAS mismatch")
		}
		input(redisHashFieldAddScript, hash, map[string]string{"field": "owned-extra", "value": "temporary field"}, "added")
		input(redisHashFieldAddScript, hash, map[string]string{"field": "owned-extra", "value": "overwrite"}, "exists")
		input(redisHashFieldDeleteScript, hash, map[string]string{"field": "owned-extra", "old": "wrong"}, "changed")
		input(redisHashFieldDeleteScript, hash, map[string]string{"field": "owned-extra", "old": "temporary field"}, "deleted")
	})
	t.Run("logical_db_selection_and_owned_key_unlink", func(t *testing.T) {
		var empty []json.RawMessage
		if err := redisCLIJSON(ctx, instance, 3, &empty, "SCAN", "0", "MATCH", prefix+"*", "COUNT", "50"); err != nil {
			t.Fatal(err)
		}
		page, err := parseRedisScan(empty, 3)
		if err != nil || len(page.Keys) != 0 {
			t.Fatal("db selection failed", err)
		}
		var invalid string
		if err := redisCLIJSON(ctx, instance, 16, &invalid, "TYPE", key); err == nil {
			t.Fatal("invalid logical db allowed")
		}
		tmp := prefix + "delete"
		var created int
		if err := redisSecureJSON(ctx, instance, 0, &created, "EVAL", `if redis.call('SET',KEYS[1],'owned temporary','NX','EX',86400) then return 1 else return 0 end`, "1", tmp); err != nil || created != 1 {
			t.Fatal("temporary owned seed", err)
		}
		var deleted int
		if err := redisCLIJSON(ctx, instance, 0, &deleted, "UNLINK", tmp); err != nil || deleted != 1 {
			t.Fatal("owned unlink", err)
		}
		var kind string
		if err := redisCLIJSON(ctx, instance, 0, &kind, "TYPE", tmp); err != nil || kind != "none" {
			t.Fatal("unlink not effective", err)
		}
	})
	t.Log("genuine Redis 8.2.11 typed key transport qualified; five owned UI fixtures retained with one-day TTL; original keys and credentials untouched")
}
