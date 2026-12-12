//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"testing"

	"local/panel/internal/core"
)

func TestMySQLMemoryPolicyRetainsLegacyDefaultAndRejectsForeignFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private MySQL storage requires a root-owned fixture")
	}
	dirPath := t.TempDir()
	dir, err := os.Open(dirPath)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	server := core.ID()
	got, err := readMySQLMemoryPolicy(dir, server)
	if err != nil || got.Enabled == nil || *got.Enabled || got.Revision != mysqlMemoryInitialRevision {
		t.Fatalf("old instance lost its default: %#v %v", got, err)
	}
	enabled := true
	valid := mysqlMemoryPolicy{ServerID: server, Revision: core.ID(), Enabled: &enabled}
	path := filepath.Join(dirPath, mysqlMemoryPolicyName)
	if err := writeJSON(path, valid); err != nil {
		t.Fatal(err)
	}
	got, err = readMySQLMemoryPolicy(dir, server)
	if err != nil || got.Enabled == nil || !*got.Enabled || got.Revision != valid.Revision {
		t.Fatalf("saved policy was not preserved: %#v %v", got, err)
	}
	if _, err := readMySQLMemoryPolicy(dir, core.ID()); err == nil {
		t.Fatal("a policy belonging to another instance was accepted")
	}
	original := path + ".original"
	if err := os.Rename(path, original); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(original, path); err != nil {
		t.Fatal(err)
	}
	if _, err := readMySQLMemoryPolicy(dir, server); err == nil {
		t.Fatal("symlinked policy was accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(original, path); err != nil {
		t.Fatal(err)
	}
	if _, err := readMySQLMemoryPolicy(dir, server); err == nil {
		t.Fatal("shared-inode policy was accepted")
	}
}
