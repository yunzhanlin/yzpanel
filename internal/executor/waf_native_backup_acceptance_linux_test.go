//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Explicit acceptance inputs are private candidate evidence. This test never
// registers a restored engine, starts Nginx or changes managed site files.
func TestWAFNativeBackupActualRestoredModuleProbe(t *testing.T) {
	workspace := os.Getenv("PANEL_WAF_NATIVE_BACKUP_QA_WORKSPACE")
	if os.Getenv("PANEL_WAF_NATIVE_BACKUP_QA") != "1" {
		t.Skip("explicit root native-backup acceptance opt-in required")
	}
	if os.Geteuid() != 0 || workspace != "/var/lib/panel-m260-qa/restored-native-material" {
		t.Fatal("unexpected native-backup acceptance workspace")
	}
	parent, err := openPrivateBackupRoot(filepath.Dir(workspace))
	if err != nil {
		t.Fatal(err)
	}
	parent.Close()
	raw, err := readPrivateSystemRestoreFile(filepath.Join(workspace, "engine-record.json"), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	var record wafEngineBuildRecord
	if err = json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	if err = wafBuildRecordContract(record); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	nginx, err := nativeWAFService().nginxBinary()
	if err != nil || nginx != record.NginxBinary {
		t.Fatal("actual selected Nginx differs from backed-up ABI", err)
	}
	actual, err := wafNativeFileSHA(ctx, nginx, 32<<20)
	if err != nil || actual != record.NginxSHA {
		t.Fatal("actual Nginx bytes differ", err)
	}
	engine := filepath.Join(workspace, "engine")
	before, err := runtimeTreeSHA(ctx, engine, record.Prefix)
	if err != nil || before != record.TreeSHA {
		t.Fatal("restored complete tree differs", err)
	}
	probe, err := os.MkdirTemp(filepath.Dir(workspace), ".native-backup-abi-")
	if err != nil {
		t.Fatal(err)
	}
	// Retain actual Nginx output/config in this test-owned private directory.
	if err = probeWAFNativeModule(ctx, nativeWAFService(), nginx, engine, probe); err != nil {
		t.Fatal("restored module ABI or full CRS syntax rejected", err)
	}
	after, err := runtimeTreeSHA(ctx, engine, record.Prefix)
	if err != nil || after != before {
		t.Fatal("ABI probe changed restored engine material", err)
	}
	t.Log("restored module ABI and complete CRS syntax accepted without site activation", probe)
}
