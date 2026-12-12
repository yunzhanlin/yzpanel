//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func TestPHPSessionPolicySavesExactReleaseAndRejectsStaleRevision(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("native test exercises root-owned policy files")
	}
	release, ok := runtimecatalog.Find("php-8.5.13")
	if !ok {
		t.Fatal("required exact release fixture is missing")
	}
	other, ok := runtimecatalog.Find("php-8.4.28")
	if !ok {
		t.Fatal("required peer release fixture is missing")
	}
	path := t.TempDir()
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	original, err := readPHPSessionPolicy(dir, release)
	if err != nil || original != core.DefaultPHPSessionPolicy(release) || phpSessionIniArgs(original) != nil {
		t.Fatal("unset runtime session policy changed startup", err)
	}
	request := core.PHPSessionPolicyChange{ExpectedRevision: original.Revision, LifetimeSeconds: 7200, CollectionPct: 2}
	applied, err := updatePHPSessionPolicy(dir, release, request)
	if err != nil || applied.Revision == original.Revision || applied.LifetimeSeconds != 7200 || applied.CollectionPct != 2 {
		t.Fatalf("change did not persist exactly: %#v %v", applied, err)
	}
	expected := []string{"-d", "session.gc_maxlifetime=7200", "-d", "session.gc_probability=2", "-d", "session.gc_divisor=100"}
	if !slices.Equal(phpSessionIniArgs(applied), expected) {
		t.Fatal("validated session parameters did not become the FPM startup definitions")
	}
	if _, err := updatePHPSessionPolicy(dir, release, request); err == nil {
		t.Fatal("stale session policy revision was accepted")
	}
	peer, err := readPHPSessionPolicy(dir, other)
	if err != nil || peer != core.DefaultPHPSessionPolicy(other) {
		t.Fatal("a different exact runtime was modified", err)
	}
	fixture := filepath.Join(path, release.ID+".json")
	info, err := os.Lstat(fixture)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("session configuration is not a persisted private file")
	}
	restore := core.PHPSessionPolicyChange{ExpectedRevision: applied.Revision, CollectionPct: -1}
	restored, err := updatePHPSessionPolicy(dir, release, restore)
	if err != nil || restored.Revision == original.Revision || phpSessionIniArgs(restored) != nil {
		t.Fatalf("return to vendor defaults failed to preserve revision semantics: %#v %v", restored, err)
	}
}
