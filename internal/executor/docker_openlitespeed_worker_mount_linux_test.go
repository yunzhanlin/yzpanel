//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenLiteSpeedWorkerAllowsOnlyVerifiedSandboxMount(t *testing.T) {
	if os.Getenv("PANEL_QA_OLS_SANDBOX_BIND") != "1" {
		t.Skip("requires an isolated Linux native bind fixture")
	}
	fixture := t.TempDir()
	relative := "vhosts/example"
	target := filepath.Join(fixture, relative)
	foreign := filepath.Join(fixture, "foreign")
	for _, name := range []string{target, foreign} {
		if err := os.MkdirAll(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	volume, err := os.Open(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer volume.Close()
	var original unix.Stat_t
	if err := unix.Lstat(target, &original); err != nil {
		t.Fatal(err)
	}
	authority := openLiteSpeedDirectoryIdentity(target, original)
	ctx := context.WithValue(context.Background(), openLiteSpeedDirectoryAuthorityKey{}, authority)
	check := func(scope context.Context, expected error) {
		t.Helper()
		f, err := openLiteSpeedSiteDirectory(scope, volume, relative, target)
		if f != nil {
			f.Close()
		}
		if !errors.Is(err, expected) {
			t.Fatalf("got %v, want %v", err, expected)
		}
	}
	if err := unix.Mount(target, target, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	defer unix.Unmount(target, 0)
	check(context.Background(), unix.EXDEV)
	check(ctx, nil)
	if err := unix.Mount(foreign, target, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	defer unix.Unmount(target, 0)
	if f, err := openLiteSpeedSiteDirectory(ctx, volume, relative, target); err == nil {
		f.Close()
		t.Fatal("same-device foreign mount was accepted")
	}
	if err := os.Symlink(target, filepath.Join(fixture, "link")); err != nil {
		t.Fatal(err)
	}
	if f, err := openLiteSpeedSiteDirectory(ctx, volume, "link", target); err == nil {
		f.Close()
		t.Fatal("symbolic link was accepted")
	}
}
