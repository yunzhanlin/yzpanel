//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPHPRuntimeIniRejectsUntrustedLeaves(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("ownership checks require a root-owned QA fixture")
	}
	path := t.TempDir()
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()

	ini := filepath.Join(path, "php.ini")
	const data = "memory_limit=128M\n"
	if err := os.WriteFile(ini, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	if raw, err := readPHPRuntimeIni(dir); err != nil || string(raw) != data {
		t.Fatal("exact INI bytes unavailable", err)
	}
	hardlink := filepath.Join(path, "hardlink")
	if err := os.Link(ini, hardlink); err != nil {
		t.Fatal(err)
	}
	if _, err := readPHPRuntimeIni(dir); err == nil {
		t.Fatal("accepted multiply linked PHP INI")
	}
	if err := os.Remove(ini); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hardlink, ini); err != nil {
		t.Fatal(err)
	}
	if _, err := readPHPRuntimeIni(dir); err == nil {
		t.Fatal("followed PHP INI symlink")
	}
	if err := os.Remove(ini); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(ini, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPHPRuntimeIni(dir); err == nil {
		t.Fatal("accepted PHP INI FIFO")
	}
}
