//go:build linux

package executor

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSFTPChrootCleanupRemovesOnlyEmptyDirectories(t *testing.T) {
	for _, layout := range []string{"empty", "nonempty", "symlink"} {
		t.Run(layout, func(t *testing.T) {
			root := t.TempDir()
			chroot := filepath.Join(root, "chroot")
			target := filepath.Join(chroot, "site")
			if err := os.Mkdir(chroot, 0700); err != nil {
				t.Fatal(err)
			}
			if layout == "symlink" {
				outside := filepath.Join(root, "outside")
				if err := os.Mkdir(outside, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, target); err != nil {
					t.Fatal(err)
				}
				if err := removeSFTPChroot(chroot); !errors.Is(err, unix.ENOTDIR) {
					t.Fatalf("expected symlink refusal, got %v", err)
				}
				if got, err := os.Readlink(target); err != nil || got != outside {
					t.Fatalf("symlink changed: %q, %v", got, err)
				}
				return
			}
			if err := os.Mkdir(target, 0700); err != nil {
				t.Fatal(err)
			}
			if layout == "nonempty" {
				file := filepath.Join(target, "keep.txt")
				if err := os.WriteFile(file, []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := removeSFTPChroot(chroot); !errors.Is(err, unix.ENOTEMPTY) {
					t.Fatalf("expected nonempty refusal, got %v", err)
				}
				if data, err := os.ReadFile(file); err != nil || string(data) != "keep" {
					t.Fatalf("unexpected file change: %q, %v", data, err)
				}
				return
			}
			for range 2 {
				if err := removeSFTPChroot(chroot); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := os.Lstat(chroot); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("empty chroot still present: %v", err)
			}
		})
	}
}

func TestSFTPChrootCleanupPreservesRealBindMount(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("PANEL_QA_SFTP_PRIVATE_MOUNT") != "1" {
		t.Skip("requires an explicit private Linux mount namespace")
	}
	manager := os.Getenv("PANEL_QA_SFTP_MANAGER_MOUNT")
	self, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil || !strings.HasPrefix(manager, "mnt:[") || self == manager {
		t.Fatalf("mount namespace not isolated: %q %q %v", self, manager, err)
	}
	root := t.TempDir()
	chroot := filepath.Join(root, "chroot")
	target := filepath.Join(chroot, "site")
	source := filepath.Join(root, "public")
	for _, dir := range []string{chroot, target, source, filepath.Join(source, "nested")} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(source, "nested", "site.txt")
	if err := os.WriteFile(file, []byte("website data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(source, target, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	mounted := true
	t.Cleanup(func() {
		if mounted {
			if err := unix.Unmount(target, 0); err != nil {
				t.Error(err)
			}
		}
	})
	original, err := os.Stat(source)
	if err != nil {
		t.Fatal(err)
	}
	view, err := os.Stat(target)
	if err != nil || !os.SameFile(original, view) {
		t.Fatalf("target is not the original bind mount: %v", err)
	}
	if err := removeSFTPChroot(chroot); !errors.Is(err, unix.EBUSY) {
		t.Fatalf("expected busy mount refusal, got %v", err)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "website data" {
		t.Fatalf("mounted website changed: %q, %v", data, err)
	}
	if err := unix.Unmount(target, 0); err != nil {
		t.Fatal(err)
	}
	mounted = false
	if err := removeSFTPChroot(chroot); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "website data" {
		t.Fatalf("website data changed after unmount: %q, %v", data, err)
	}
}
