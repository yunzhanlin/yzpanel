//go:build linux

package executor

import (
	"context"
	"slices"
	"testing"
)

func TestFTPRuntimeCompilerBlocksUpgradeWhileRunningQueuedOrFailed(t *testing.T) {
	const unit = "panel-ftp-runtime-build.service"
	if !programQueueCriticalUnit(unit) || programQueueCriticalUnit("panel-ftp-runtime-build-other.service") {
		t.Fatal("fixed compiler queue classification is not exact")
	}
	for _, state := range []string{"active running", "activating start", "failed failed", "deactivating stop"} {
		if decodeProgramQueueUnits(unit+" loaded "+state+" FTP compiler\n") == nil {
			t.Fatal("unfinished FTP compiler admitted by upgrade", state)
		}
	}
	if err := decodeProgramQueueUnits(unit + " loaded inactive dead Completed\n"); err != nil {
		t.Fatal(err)
	}
	if decodeProgramQueueJobs("1 "+unit+" start waiting\n") == nil {
		t.Fatal("queued FTP compiler ignored")
	}
	queried := false
	err := checkProgramUpgradeNativeUnits(context.Background(), func(_ context.Context, name string, args ...string) (string, error) {
		if name != "/usr/bin/systemctl" {
			t.Fatal(name)
		}
		if len(args) > 0 && args[0] == "list-units" {
			queried = slices.Contains(args, unit)
		}
		return "", nil
	})
	if err != nil || !queried {
		t.Fatal("classification without actual fixed native enumeration", queried, err)
	}
}
