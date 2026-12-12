//go:build linux

package executor

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestMySQLStorageSwitchWillOnlyReplaceTheExactManagedMount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("native mount-unit file verification needs root ownership")
	}
	path := t.TempDir()
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	const name = "owned-data.mount"
	mount := filepath.Join(path, name)
	previous, next := []byte("What=/mnt/previous/private\n"), []byte("What=/mnt/next/private\n")
	foreign := []byte("What=/mnt/admin-controlled\n")
	if err := os.WriteFile(mount, foreign, 0644); err != nil {
		t.Fatal(err)
	}
	if err := replaceMySQLSwitchUnit(dir, name, previous, next); err == nil {
		t.Fatal("replaced an unrelated mount definition")
	}
	got, err := os.ReadFile(mount)
	if err != nil || !bytes.Equal(got, foreign) {
		t.Fatal("unmanaged mount was modified", err)
	}
	if err := os.WriteFile(mount, previous, 0644); err != nil {
		t.Fatal(err)
	}
	if err := replaceMySQLSwitchUnit(dir, name, previous, next); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(mount)
	if err != nil {
		t.Fatal(err)
	}
	if err := replaceMySQLSwitchUnit(dir, name, previous, next); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(mount)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("repeat unnecessarily replaced the mounted file", err)
	}
	got, err = os.ReadFile(mount)
	if err != nil || !bytes.Equal(got, next) {
		t.Fatal("new mount definition did not match request", err)
	}
	if err := os.Rename(mount, filepath.Join(path, "redirected.mount")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("redirected.mount", mount); err != nil {
		t.Fatal(err)
	}
	if err := replaceMySQLSwitchUnit(dir, name, previous, next); err == nil {
		t.Fatal("accepted a symbolic link for a persistent mount")
	}
}
