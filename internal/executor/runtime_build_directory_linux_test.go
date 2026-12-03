//go:build linux

package executor

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"
)

func TestRuntimeBuildDirectoryAdoptsOnlyLegacyTaskAndSeparatesSourceFromCompiler(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("owned Linux root directory acceptance")
	}
	a, err := user.Lookup("panel-build")
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(a.Uid)
	gid, _ := strconv.Atoi(a.Gid)
	parent, err := os.MkdirTemp("/var/tmp", "panel-native-cache-boundary-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(parent)
	if err := os.Chmod(parent, 0755); err != nil {
		t.Fatal(err)
	}
	const id = "33633633633633633633633633633633"
	base := filepath.Join(parent, id)
	work := filepath.Join(base, "work")
	source := filepath.Join(base, "source.tar.gz")
	if err := os.MkdirAll(work, 0755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{base, work} {
		if err := os.Chown(p, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(source, []byte("old incomplete source evidence"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(source, uid, gid); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(source)
	got, err := prepareLegacyRuntimeBuildDirectory(parent, id, uint32(uid))
	if err != nil || got != base {
		t.Fatal(got, err)
	}
	after, _ := os.Stat(source)
	if !sameRuntimeSourceFile(before, after) {
		t.Fatal("legacy source evidence changed")
	}
	if err := ownedRuntimePath(base, true); err != nil {
		t.Fatal("task entry not controlled by executor", err)
	}
	cache := filepath.Join(base, "source-cache")
	if err := ownedRuntimePath(cache, true); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		path    string
		allowed bool
	}{{filepath.Join(work, "compiler-output"), true}, {filepath.Join(cache, "untrusted-input"), false}, {filepath.Join(parent, "foreign-task"), false}} {
		err := exec.Command("/usr/sbin/runuser", "-u", "panel-build", "--", "/usr/bin/touch", item.path).Run()
		if (err == nil) != item.allowed {
			t.Fatal("unprivileged write boundary", item.path, err)
		}
	}
	if _, err := prepareLegacyRuntimeBuildDirectory(parent, id, uint32(uid)); err != nil {
		t.Fatal("idempotent original task retry failed", err)
	}
	final, _ := os.Stat(source)
	if !sameRuntimeSourceFile(before, final) {
		t.Fatal("replay touched old evidence")
	}
}

func TestRuntimeBuildDirectoryRefusesForeignRootLinksAndWritableTasks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("owned Linux root directory acceptance")
	}
	a, err := user.Lookup("panel-build")
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(a.Uid)
	gid, _ := strconv.Atoi(a.Gid)
	const id = "33633633633633633633633633633634"
	for _, kind := range []string{"untrusted-parent", "link", "writable-task", "foreign-task", "foreign-private-cache"} {
		t.Run(kind, func(t *testing.T) {
			parent := t.TempDir()
			base := filepath.Join(parent, id)
			switch kind {
			case "untrusted-parent":
				if err := os.Chown(parent, uid, gid); err != nil {
					t.Fatal(err)
				}
			case "link":
				if err := os.Symlink(t.TempDir(), base); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.Mkdir(base, 0755); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "writable-task":
					if err := os.Chmod(base, 0777); err != nil {
						t.Fatal(err)
					}
				case "foreign-task":
					if err := os.Chown(base, 65534, 65534); err != nil {
						t.Fatal(err)
					}
				case "foreign-private-cache":
					cache := filepath.Join(base, "source-cache")
					if err := os.Mkdir(cache, 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.Chown(cache, uid, gid); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := prepareLegacyRuntimeBuildDirectory(parent, id, uint32(uid)); err == nil {
				t.Fatal("foreign cache accepted", kind)
			}
		})
	}
}
