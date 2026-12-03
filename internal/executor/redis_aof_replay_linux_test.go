//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func redisAOFMigrationFixture(t *testing.T) (string, []byte, []byte) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("actual Root-controlled private Linux directory required")
	}
	dir, err := os.MkdirTemp("/var/lib", "panel-redis-aof-owned-")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if filepath.Dir(dir) != "/var/lib" || !strings.HasPrefix(filepath.Base(dir), "panel-redis-aof-owned-") {
			t.Fatal("invalid owned cleanup")
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	instance, secret := redisACLFixture()
	next := []byte(redisInstanceConfig(instance, secret))
	legacy := []byte(redisLegacyAOFConfig(string(next)))
	if err = os.WriteFile(filepath.Join(dir, "redis.conf"), legacy, 0640); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(filepath.Join(dir, "redis.conf"), 0640); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"auth.json", "instance.json", "owned-data-witness"} {
		if err = os.WriteFile(filepath.Join(dir, name), []byte("original fixture "+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, legacy, next
}

func redisAOFAssertWitnesses(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{"auth.json", "instance.json", "owned-data-witness"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(raw) != "original fixture "+name {
			t.Fatal("unrelated original file changed", name, err)
		}
	}
}

func TestRedisAOFMigrationRetainsIndependentPrivateCopyAndStableNoop(t *testing.T) {
	dir, legacy, next := redisAOFMigrationFixture(t)
	path := filepath.Join(dir, "redis.conf")
	held, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	oldInfo, err := held.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err = migrateRedisAOFConfig(dir, legacy, next); err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(cfg, next) {
		t.Fatal("fixed configuration not published", err)
	}
	backup := filepath.Join(dir, "aof-replay-upgrade-v1")
	binfo, err := os.Lstat(backup)
	if err != nil || !binfo.IsDir() || binfo.Mode().Perm() != 0700 || binfo.Sys().(*syscall.Stat_t).Uid != 0 || binfo.Sys().(*syscall.Stat_t).Gid != 0 {
		t.Fatal("backup is not Root private", err)
	}
	before := filepath.Join(backup, "redis.conf.before")
	copyInfo, err := os.Lstat(before)
	if err != nil || copyInfo.Mode().Perm() != 0600 || os.SameFile(copyInfo, oldInfo) {
		t.Fatal("backup shares the original inode or mode", err)
	}
	if _, err = held.WriteAt(bytes.Repeat([]byte("X"), len(legacy)), 0); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string][]byte{path: next, before: legacy} {
		raw, err := os.ReadFile(file)
		if err != nil || !bytes.Equal(raw, want) {
			t.Fatal("retained old write handle changed published or private bytes", file, err)
		}
	}
	var proof map[string]any
	raw, err := os.ReadFile(filepath.Join(backup, "transition.json"))
	if err != nil || json.Unmarshal(raw, &proof) != nil || proof["credentials_unchanged"] != true || proof["data_files_unchanged"] != true {
		t.Fatal("transition proof absent", err)
	}
	cfgInfo, _ := os.Stat(path)
	proofInfo, _ := os.Stat(filepath.Join(backup, "transition.json"))
	if err = migrateRedisAOFConfig(dir, legacy, next); err != nil {
		t.Fatal("exact repeated observation failed", err)
	}
	after, _ := os.Stat(path)
	afterProof, _ := os.Stat(filepath.Join(backup, "transition.json"))
	if !os.SameFile(cfgInfo, after) || !cfgInfo.ModTime().Equal(after.ModTime()) || !os.SameFile(proofInfo, afterProof) || !proofInfo.ModTime().Equal(afterProof.ModTime()) {
		t.Fatal("already fixed instance rewritten")
	}
	redisAOFAssertWitnesses(t, dir)
}

func TestRedisAOFMigrationRefusesForeignSourcesWithoutPublication(t *testing.T) {
	for _, kind := range []string{"custom", "enabled-default", "link", "hardlink", "mode", "oversize", "ancestor-link"} {
		t.Run(kind, func(t *testing.T) {
			dir, legacy, next := redisAOFMigrationFixture(t)
			path := filepath.Join(dir, "redis.conf")
			use := dir
			switch kind {
			case "custom":
				os.WriteFile(path, append(append([]byte{}, legacy...), []byte("# custom\n")...), 0640)
			case "enabled-default":
				os.WriteFile(path, bytes.Replace(legacy, []byte("default reset off"), []byte("default reset on"), 1), 0640)
			case "link":
				os.Rename(path, filepath.Join(dir, "original-config"))
				os.Symlink("original-config", path)
			case "hardlink":
				if err := os.Link(path, filepath.Join(dir, "held-original")); err != nil {
					t.Fatal(err)
				}
			case "mode":
				os.Chmod(path, 0660)
			case "oversize":
				os.WriteFile(path, bytes.Repeat([]byte("x"), 65537), 0640)
			case "ancestor-link":
				alias := dir + "-alias"
				if err := os.Symlink(dir, alias); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.Remove(alias) })
				use = alias
			}
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = migrateRedisAOFConfig(use, legacy, next); err == nil {
				t.Fatal("foreign source adopted", kind)
			}
			actual, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(actual, original) {
				t.Fatal("refused source changed", kind, err)
			}
			if _, err = os.Lstat(filepath.Join(dir, "aof-replay-upgrade-v1")); !os.IsNotExist(err) {
				t.Fatal("refusal created a backup namespace", err)
			}
			redisAOFAssertWitnesses(t, dir)
		})
	}
}

func TestRedisAOFMigrationRefusesForeignPrivateEvidence(t *testing.T) {
	for _, kind := range []string{"directory-link", "public-directory", "foreign-group", "copy-link", "copy-mode", "copy-bytes"} {
		t.Run(kind, func(t *testing.T) {
			dir, legacy, next := redisAOFMigrationFixture(t)
			backup := filepath.Join(dir, "aof-replay-upgrade-v1")
			if kind == "directory-link" {
				os.Symlink(dir, backup)
			} else {
				if err := os.Mkdir(backup, 0700); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "public-directory":
				os.Chmod(backup, 0755)
			case "foreign-group":
				os.Chown(backup, 0, 65534)
			case "copy-link":
				os.Symlink(filepath.Join(dir, "redis.conf"), filepath.Join(backup, "redis.conf.before"))
			case "copy-mode":
				os.WriteFile(filepath.Join(backup, "redis.conf.before"), legacy, 0644)
				os.Chmod(filepath.Join(backup, "redis.conf.before"), 0644)
			case "copy-bytes":
				os.WriteFile(filepath.Join(backup, "redis.conf.before"), []byte("retained foreign evidence"), 0600)
			}
			if err := migrateRedisAOFConfig(dir, legacy, next); err == nil {
				t.Fatal("foreign private evidence adopted", kind)
			}
			actual, err := os.ReadFile(filepath.Join(dir, "redis.conf"))
			if err != nil || !bytes.Equal(actual, legacy) {
				t.Fatal("refused original configuration changed", err)
			}
			redisAOFAssertWitnesses(t, dir)
		})
	}
}

func TestRedisAOFMigrationConcurrentStartsRetainOneOriginal(t *testing.T) {
	dir, legacy, next := redisAOFMigrationFixture(t)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); results <- migrateRedisAOFConfig(dir, legacy, next) }()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	actual, err := os.ReadFile(filepath.Join(dir, "redis.conf"))
	if err != nil || !bytes.Equal(actual, next) {
		t.Fatal("candidate missing", err)
	}
	old, err := os.ReadFile(filepath.Join(dir, "aof-replay-upgrade-v1/redis.conf.before"))
	if err != nil || !bytes.Equal(old, legacy) {
		t.Fatal("original evidence replaced", err)
	}
	redisAOFAssertWitnesses(t, dir)
}
