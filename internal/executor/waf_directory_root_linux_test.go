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
	// A plan can include a path outside its virtual system root, such as a
	// separately reserved configuration directory. The recursion must still
	// terminate at / and validate ancestors instead of overflowing the stack.
	if err := s.wafOwnedDirectory("/", false); err != nil {
		t.Fatal(err)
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
