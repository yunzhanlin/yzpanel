//go:build linux

package executor

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryCoreRetainsTargetCatalogInRollback(t *testing.T) {
	target, work, _ := coreTransactionFixture(t)
	d := filepath.Join(target, "app-registry/catalog")
	if e := os.MkdirAll(d, 0700); e != nil {
		t.Fatal(e)
	}
	f := filepath.Join(d, "catalog-v1.bundle.json")
	if e := os.WriteFile(f, []byte("original signed catalog cache"), 0600); e != nil {
		t.Fatal(e)
	}
	before, e := os.Stat(f)
	if e != nil {
		t.Fatal(e)
	}
	v := coreTransactionInputs()
	if _, e = transactRecoveryCore(v, target, work, 0, 0, false, nil); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(target, "app-registry")); !os.IsNotExist(e) {
		t.Fatal("target cache adopted as restored source", e)
	}
	retained, e := os.Stat(filepath.Join(work, "replacement/app-registry/catalog/catalog-v1.bundle.json"))
	if e != nil || !os.SameFile(before, retained) {
		t.Fatal("catalog cache inode lost", e)
	}
	if _, e = transactRecoveryCore(v, target, work, 0, 0, false, nil); e != nil {
		t.Fatal(e)
	}
	if _, e = transactRecoveryCore(v, target, work, 0, 0, true, nil); e != nil {
		t.Fatal(e)
	}
	after, e := os.Stat(f)
	if e != nil || !os.SameFile(before, after) {
		t.Fatal("rollback did not restore original catalog", e)
	}
}

func TestRecoveryCoreRejectsForeignCatalogMaterial(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "permissions", "fifo", "drift"} {
		t.Run(kind, func(t *testing.T) {
			target, work, _ := coreTransactionFixture(t)
			d := filepath.Join(target, "app-registry")
			if e := os.Mkdir(d, 0700); e != nil {
				t.Fatal(e)
			}
			f := filepath.Join(d, "catalog.json")
			if e := os.WriteFile(f, []byte("cache"), 0600); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "symlink":
				os.Remove(f)
				if e := os.Symlink("/etc/passwd", f); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(f, f+"-alias"); e != nil {
					t.Fatal(e)
				}
			case "permissions":
				if e := os.Chmod(f, 0644); e != nil {
					t.Fatal(e)
				}
			case "fifo":
				os.Remove(f)
				if e := unix.Mkfifo(f, 0600); e != nil {
					t.Fatal(e)
				}
			}
			var hook func(string) error
			if kind == "drift" {
				hook = func(s string) error {
					if s == "prepared" {
						return os.WriteFile(f, []byte("changed"), 0600)
					}
					return nil
				}
			}
			if _, e := transactRecoveryCore(coreTransactionInputs(), target, work, 0, 0, false, hook); e == nil {
				t.Fatal("foreign or changed cache accepted")
			}
			raw, e := os.ReadFile(filepath.Join(target, "credential-key"))
			if e != nil || len(raw) != 32 || raw[0] != 1 {
				t.Fatal("Core replaced after rejection", e)
			}
		})
	}
}
