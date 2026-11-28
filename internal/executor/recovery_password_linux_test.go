//go:build linux

package executor

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRecoveryPasswordMemoryNativeAuthenticationAndNoSecretFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root private material")
	}
	component, control, pass, work, expected, target := nativeRecoveryFixture(t)
	old, oldReport, _, err := loadWAFNativeBackup(context.Background(), component, control, pass)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(pass); err != nil {
		t.Fatal(err)
	}
	next, nextReport, _, err := loadWAFNativeBackupPassword(context.Background(), component, control, restoreTestPass)
	if err != nil || !reflect.DeepEqual(old, next) || oldReport != nextReport || next.ControlSHA256 != expected.ControlSHA256 {
		t.Fatal("memory authentication differs", err)
	}
	if _, _, _, err = loadWAFNativeBackupPassword(context.Background(), component, control, "wrong-memory-password"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if _, _, _, err = loadWAFNativeBackup(context.Background(), component, control, pass); err == nil {
		t.Fatal("CLI silently ignored missing original password file")
	}
	report, err := restoreWAFNativeEnginePassword(context.Background(), component, control, restoreTestPass, work, target)
	if err != nil || !report.EngineInstalled {
		t.Fatal(report, err)
	}
	if _, err = os.Stat(pass); !os.IsNotExist(err) {
		t.Fatal("password file re-created")
	}
	// Publication moves the staged engine to its registered managed path.
	if _, err = os.Stat(filepath.Join(target.engines, expected.Record.JobID)); err != nil {
		t.Fatal(err)
	}
}
