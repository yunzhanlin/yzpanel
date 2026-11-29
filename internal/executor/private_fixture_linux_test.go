//go:build linux

package executor

import (
	"os"
	"testing"
)

// testing.TempDir's child directory uses 0777 subject to umask. A fixture
// representing a Root-private registry must declare its own 0700 boundary,
// without changing process umask or adopting any pre-existing directory.
func privateFixtureDir(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	return path
}
