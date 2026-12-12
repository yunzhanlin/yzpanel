//go:build linux

package executor

import (
	"os"
	"slices"
	"testing"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func TestPHPRequestDefaultsPinnableByReleaseAndRevision(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires native access to root-private version settings")
	}
	release, ok := runtimecatalog.Find("php-8.5.13")
	peer, peerOK := runtimecatalog.Find("php-8.4.28")
	if !ok || !peerOK {
		t.Fatal("test runtimes are missing")
	}
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	original, err := readPHPRequestDefaults(dir, release)
	if err != nil || !original.ValidFor(release) || len(original.Limits.IniArgs()) != 0 {
		t.Fatal("unconfigured runtime did not inherit", err)
	}

	memory, upload, post, execution, input := 96, 3, 12, 0, -1
	change := core.PHPRequestDefaultsChange{ExpectedRevision: original.Revision, Limits: &core.PHPRequestLimits{
		MemoryMB: &memory, UploadMB: &upload, PostMB: &post, MaxExecutionSeconds: &execution, MaxInputTimeSeconds: &input,
	}}
	got, err := updatePHPRequestDefaults(dir, release, change)
	expected := []string{"-d", "memory_limit=96M", "-d", "upload_max_filesize=3M", "-d", "post_max_size=12M", "-d", "max_execution_time=0", "-d", "max_input_time=-1"}
	if err != nil || got.Revision == original.Revision || !slices.Equal(got.Limits.IniArgs(), expected) {
		t.Fatal("configured FPM arguments were not preserved", got.Revision, err)
	}
	if _, err := updatePHPRequestDefaults(dir, release, change); err == nil {
		t.Fatal("stale revision was accepted")
	}
	unchanged, err := readPHPRequestDefaults(dir, peer)
	if err != nil || unchanged.Revision != core.InheritedPHPRequestDefaults(peer).Revision || len(unchanged.Limits.IniArgs()) != 0 {
		t.Fatal("a different release was affected", err)
	}
	change.ExpectedRevision, change.Limits = got.Revision, &core.PHPRequestLimits{}
	reset, err := updatePHPRequestDefaults(dir, release, change)
	if err != nil || reset.Revision == got.Revision || len(reset.Limits.IniArgs()) != 0 {
		t.Fatal("the installed base INI could not be restored as the default", err)
	}
}
