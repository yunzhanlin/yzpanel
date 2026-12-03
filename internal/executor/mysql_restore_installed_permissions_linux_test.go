//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Reproduce the actual install contract: root:panel 0750 shared parent, strictly
// private registry and lock leaves. The former 0700-only parent check rejected
// a normal restore before its guard, even though private QA roots passed.
func TestMySQLRestoreInstalledStateParentPermissions(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux installation contract required")
	}
	for _, mode := range []os.FileMode{0700, 0750, 0755} {
		t.Run(mode.String(), func(t *testing.T) {
			parent := privateFixtureDir(t)
			if e := os.Chmod(parent, mode); e != nil {
				t.Fatal(e)
			}
			original, e := os.Stat(parent)
			if e != nil {
				t.Fatal(e)
			}
			for _, name := range []string{"mysql-restore-plans", "mysql-rehearsals"} {
				r, e := mysqlRehearsalRoot(filepath.Join(parent, name))
				if e != nil {
					t.Fatal("normal shared state parent rejected", e)
				}
				r.Close()
				st, e := os.Stat(filepath.Join(parent, name))
				if e != nil || st.Mode().Perm() != 0700 {
					t.Fatal("private child changed", e)
				}
			}
			lock, e := lockMySQLBackupUseAt(parent, false)
			if e != nil {
				t.Fatal("normal shared state lock rejected", e)
			}
			info, e := lock.Stat()
			if e != nil || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != 0 {
				t.Fatal("lock not private", e)
			}
			if exclusive, e := lockMySQLBackupUseAt(parent, true); e == nil {
				exclusive.Close()
				t.Fatal("restore lost retention lock")
			}
			lock.Close()
			after, e := os.Stat(parent)
			if e != nil || original.Mode() != after.Mode() || original.Sys().(*syscall.Stat_t).Ino != after.Sys().(*syscall.Stat_t).Ino {
				t.Fatal("parent permissions/identity changed", e)
			}
		})
	}
}

func TestMySQLRestoreStateParentRefusesUnsafeOwnershipAndLeaves(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux installation contract required")
	}
	for _, kind := range []string{"group-writable", "other-writable", "foreign-owner", "linked-parent", "linked-lock", "hardlinked-lock", "public-lock", "public-registry"} {
		t.Run(kind, func(t *testing.T) {
			base := privateFixtureDir(t)
			if e := os.Chmod(base, 0700); e != nil {
				t.Fatal(e)
			}
			parent := filepath.Join(base, "state")
			if e := os.Mkdir(parent, 0750); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "group-writable":
				os.Chmod(parent, 0770)
			case "other-writable":
				os.Chmod(parent, 0752)
			case "foreign-owner":
				if e := os.Chown(parent, 65534, 65534); e != nil {
					t.Fatal(e)
				}
			case "linked-parent":
				link := filepath.Join(base, "alias")
				if e := os.Symlink(parent, link); e != nil {
					t.Fatal(e)
				}
				parent = link
			case "linked-lock", "hardlinked-lock", "public-lock":
				source := filepath.Join(base, "sentinel")
				if e := os.WriteFile(source, []byte("keep original"), 0600); e != nil {
					t.Fatal(e)
				}
				lock := filepath.Join(parent, "mysql-backup-use.lock")
				var e error
				if kind == "linked-lock" {
					e = os.Symlink(source, lock)
				} else if kind == "hardlinked-lock" {
					e = os.Link(source, lock)
				} else {
					e = os.WriteFile(lock, []byte("keep public lock"), 0640)
				}
				if e != nil {
					t.Fatal(e)
				}
			case "public-registry":
				if e := os.Mkdir(filepath.Join(parent, "mysql-rehearsals"), 0750); e != nil {
					t.Fatal(e)
				}
			}
			if kind == "public-registry" {
				if root, e := mysqlRehearsalRoot(filepath.Join(parent, "mysql-rehearsals")); e == nil {
					root.Close()
					t.Fatal("public private registry accepted")
				}
				st, _ := os.Stat(filepath.Join(parent, "mysql-rehearsals"))
				if st.Mode().Perm() != 0750 {
					t.Fatal("unexpected registry chmod")
				}
			} else {
				if f, e := lockMySQLBackupUseAt(parent, false); e == nil {
					f.Close()
					t.Fatal("unsafe lock parent/leaf accepted")
				}
				if kind == "group-writable" || kind == "other-writable" || kind == "foreign-owner" || kind == "linked-parent" {
					if root, e := mysqlRehearsalRoot(filepath.Join(parent, "mysql-rehearsals")); e == nil {
						root.Close()
						t.Fatal("unsafe registry parent accepted")
					}
					if _, e := os.Lstat(filepath.Join(parent, "mysql-rehearsals")); !os.IsNotExist(e) {
						t.Fatal("unsafe parent mutated", e)
					}
				}
			}
			if kind == "linked-lock" || kind == "hardlinked-lock" || kind == "public-lock" {
				raw, e := os.ReadFile(filepath.Join(base, "sentinel"))
				if e != nil || string(raw) != "keep original" {
					t.Fatal("foreign lock target changed", e)
				}
			}
		})
	}
}
