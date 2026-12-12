//go:build linux

package executor

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
)

func TestHardeningUserCronSpoolRequiresExactOwnershipAndNoFollow(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires native root-owned Cron fixture")
	}
	parent := t.TempDir()
	base := filepath.Join(parent, "var", "spool", "cron")
	if err := os.MkdirAll(base, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, "crontabs")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 0, 123); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0730|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	target, ok := core.FindHardeningProtectionTarget(core.HardeningUserCronDirectory)
	if !ok || target.Path() != "/var/spool/cron/crontabs" {
		t.Fatal("Cron protection scope changed")
	}
	root, err := openHardeningCronSpool(base)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	stat, err := readHardeningFileNamedStat(root, target.Relative)
	if err != nil || !hardeningFileModeMatches(stat, target) {
		t.Fatal("Debian-style spool metadata was refused", err)
	}
	for _, change := range []func(*unix.Statx_t){
		func(s *unix.Statx_t) { s.Gid = 0 },
		func(s *unix.Statx_t) { s.Uid = 123 },
		func(s *unix.Statx_t) { s.Mode &^= 01000 },
		func(s *unix.Statx_t) { s.Mode |= 0002 },
	} {
		incompatible := stat
		change(&incompatible)
		if hardeningFileModeMatches(incompatible, target) {
			t.Fatal("nonstandard spool ownership or permissions were accepted")
		}
	}
	if err := os.Symlink(filepath.Join(parent, "var"), filepath.Join(parent, "alias")); err != nil {
		t.Fatal(err)
	}
	if f, err := openHardeningCronSpool(filepath.Join(parent, "alias", "spool", "cron")); !errors.Is(err, unix.ELOOP) {
		if f != nil {
			f.Close()
		}
		t.Fatal("intermediate spool symlink was not refused", err)
	}
}
