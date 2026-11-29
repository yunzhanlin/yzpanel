//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWAFIsolatedDirectoryTraversalStopsAtOperatingSystemRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root directory trust verification")
	}
	root := t.TempDir()
	s := New(Config{SystemRoot: filepath.Join(root, "isolated-system"), ConfDir: filepath.Join(root, "sites"), StateDir: filepath.Join(root, "state")})
	// The OS root is outside an isolated declared trust root. Traversal must
	// terminate by refusing it, never recurse forever or adopt ancestors.
	if err := s.wafOwnedDirectory("/", false); err == nil {
		t.Fatal("operating system root adopted as isolated configuration authority")
	}
	bad := filepath.Join(root, "writable")
	if err := os.Mkdir(bad, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bad, 0777); err != nil {
		t.Fatal(err)
	}
	if err := s.wafOwnedDirectory(filepath.Join(bad, "candidate"), true); err == nil {
		t.Fatal("writable ancestor accepted")
	}
	if _, err := os.Lstat(filepath.Join(bad, "candidate")); !os.IsNotExist(err) {
		t.Fatal("candidate created under untrusted ancestor", err)
	}
}
