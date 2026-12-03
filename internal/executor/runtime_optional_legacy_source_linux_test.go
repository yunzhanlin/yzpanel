//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func optionalLegacySourceFixture(t *testing.T) (string, string, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("actual Root namespace acceptance")
	}
	if err := ownedRuntimePath("/var/lib/panel-executor", true); err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp("/var/lib/panel-executor", ".optional-legacy-source-qa-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	return root, strings.Repeat("7", 32), runtimeSourceCacheTestDigest("reviewed old source bytes")
}

func TestOptionalLegacyRuntimeSourceAbsenceDoesNotCreateOldDirectories(t *testing.T) {
	for _, stage := range []string{"base", "task", "cache", "archive"} {
		t.Run(stage, func(t *testing.T) {
			root, id, want := optionalLegacySourceFixture(t)
			base := filepath.Join(root, "legacy")
			task := filepath.Join(base, id)
			cache := filepath.Join(task, "source-cache")
			for _, p := range []string{base, task, cache} {
				if stage == "base" && p == base || stage == "task" && p == task || stage == "cache" && p == cache {
					break
				}
				if err := os.Mkdir(p, 0700); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Stat(root)
			if err != nil {
				t.Fatal(err)
			}
			ok, err := verifiedOptionalLegacyRuntimeSourceCache(context.Background(), base, id, "source.tar.gz", want)
			if err != nil || ok {
				t.Fatal(ok, err)
			}
			after, err := os.Stat(root)
			if err != nil || !sameRuntimeSourceFile(before, after) {
				t.Fatal("read changed namespace", err)
			}
			missing := map[string]string{"base": base, "task": task, "cache": cache, "archive": filepath.Join(cache, "source.tar.gz")}[stage]
			if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("absence was repaired", err)
			}
		})
	}
}

func TestOptionalLegacyRuntimeSourceReusesOnlyUnchangedReviewedBytes(t *testing.T) {
	root, id, want := optionalLegacySourceFixture(t)
	cache := filepath.Join(root, id, "source-cache")
	if err := os.MkdirAll(cache, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(cache, "source.tar.gz")
	data := []byte("reviewed old source bytes")
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Lstat(p)
	for i := 0; i < 2; i++ {
		ok, err := verifiedOptionalLegacyRuntimeSourceCache(context.Background(), root, id, "source.tar.gz", want)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	after, _ := os.Lstat(p)
	got, _ := os.ReadFile(p)
	if !sameRuntimeSourceFile(before, after) || string(got) != string(data) {
		t.Fatal("original source changed")
	}
}

func TestOptionalLegacyRuntimeSourceRefusesUnsafeExistingComponents(t *testing.T) {
	for _, kind := range []string{"base-link", "task-link", "cache-link", "archive-link", "base-writable", "task-writable", "cache-writable", "archive-writable", "base-foreign", "task-foreign", "cache-foreign", "archive-foreign", "archive-hardlink", "archive-fifo"} {
		t.Run(kind, func(t *testing.T) {
			root, id, want := optionalLegacySourceFixture(t)
			base := filepath.Join(root, "legacy")
			task := filepath.Join(base, id)
			cache := filepath.Join(task, "source-cache")
			archive := filepath.Join(cache, "source.tar.gz")
			for _, p := range []string{base, task, cache} {
				if err := os.Mkdir(p, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(archive, []byte("reviewed old source bytes"), 0600); err != nil {
				t.Fatal(err)
			}
			path := map[string]string{"base": base, "task": task, "cache": cache, "archive": archive}[strings.Split(kind, "-")[0]]
			switch {
			case strings.HasSuffix(kind, "-link"):
				retained := path + "-original"
				if err := os.Rename(path, retained); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(retained, path); err != nil {
					t.Fatal(err)
				}
			case strings.HasSuffix(kind, "-writable"):
				if err := os.Chmod(path, 0777); err != nil {
					t.Fatal(err)
				}
			case strings.HasSuffix(kind, "-foreign"):
				if err := os.Chown(path, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			case kind == "archive-hardlink":
				if err := os.Link(archive, archive+"-second"); err != nil {
					t.Fatal(err)
				}
			case kind == "archive-fifo":
				if err := os.Remove(archive); err != nil {
					t.Fatal(err)
				}
				if err := syscall.Mkfifo(archive, 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := verifiedOptionalLegacyRuntimeSourceCache(context.Background(), base, id, "source.tar.gz", want); err == nil || ok {
				t.Fatal("unsafe legacy input accepted", kind, ok, err)
			}
			after, err := os.Lstat(path)
			if err != nil || !sameRuntimeSourceFile(before, after) {
				t.Fatal("unsafe original repaired", err)
			}
		})
	}
}

func TestOptionalLegacyRuntimeSourceRejectsInvalidIdentityBeforeFilesystem(t *testing.T) {
	root, id, want := optionalLegacySourceFixture(t)
	for _, v := range []struct{ base, id, name, sum string }{{"relative", id, "source.tar.gz", want}, {root, "../bad", "source.tar.gz", want}, {root, id, "../source.tar.gz", want}, {root, id, "source.tar.gz", "invalid"}} {
		if ok, err := verifiedOptionalLegacyRuntimeSourceCache(context.Background(), v.base, v.id, v.name, v.sum); err == nil || ok {
			t.Fatal("invalid identity accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ok, err := verifiedOptionalLegacyRuntimeSourceCache(ctx, root, id, "source.tar.gz", want); !errors.Is(err, context.Canceled) || ok {
		t.Fatal(ok, err)
	}
}
