//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"testing"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func TestManagedMySQLConfigurationMatchesFileAndTracksPortOverride(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a root-owned MySQL configuration fixture")
	}
	base := t.TempDir()
	dir, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	release, _ := runtimecatalog.Find("mysql-8.4.13.1")
	manifest := mysqlManifest{Server: core.DatabaseServer{ID: core.ID(), ReleaseID: release.ID, Port: 13876}}
	path := filepath.Join(base, "my.cnf")
	current := managedMySQLConfig(manifest.Server, release)
	if err := os.WriteFile(path, []byte(current), 0640); err != nil {
		t.Fatal(err)
	}
	if got := inspectManagedMySQLConfig(dir, manifest); got.State != "ready" || got.Content != current ||
		got.FilePort != 13876 || got.StartupPort != 13876 {
		t.Fatal("unmodified file could not be verified", got.State)
	}
	manifest.Server.Port = 13877
	if got := inspectManagedMySQLConfig(dir, manifest); got.State != "differs" || got.Content != "" {
		t.Fatal("unrecorded port mismatch was accepted", got.State)
	}
	manifest.LastPortJobID = core.ID()
	if got := inspectManagedMySQLConfig(dir, manifest); got.State != "ready" || got.Content != current ||
		got.FilePort != 13876 || got.StartupPort != 13877 {
		t.Fatal("acknowledged port override changed the original file view", got.State)
	}
	if err := os.WriteFile(path, []byte(current+"# external option\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if got := inspectManagedMySQLConfig(dir, manifest); got.State != "differs" || got.Content != "" {
		t.Fatal("unmanaged file contents appeared in the result", got.State)
	}
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".original", path); err != nil {
		t.Fatal(err)
	}
	if got := inspectManagedMySQLConfig(dir, manifest); got.State != "unavailable" || got.Content != "" {
		t.Fatal("symbolic linked file appeared in the result", got.State)
	}
}
