//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Hold the installed release lease through authentication and every phase.
// Updates take the exclusive side of this existing lock, then recheck recovery.
func recoveryWorkerInstalledLease() (*os.File, error) {
	self, e := os.Executable()
	if e != nil {
		return nil, e
	}
	lock, current, e := installedExecutorLeaseAt("/", self)
	if e != nil {
		return nil, e
	}
	keep := false
	defer func() {
		if !keep {
			lock.Close()
		}
	}()
	read := func(path string, limit int64) ([]byte, error) { return readInstalledInput("/", path, limit) }
	for _, name := range []string{"panel.service", recoveryProgressUnit} {
		expected, e := read(filepath.Join(current, "systemd", name), 256<<10)
		if e != nil {
			return nil, e
		}
		expected = bytes.ReplaceAll(expected, []byte("/opt/panel/bin/"), []byte("/opt/panel/current/bin/"))
		expected = bytes.ReplaceAll(expected, []byte("/opt/panel/web"), []byte("/opt/panel/current/web"))
		expected = bytes.ReplaceAll(expected, []byte("development "), nil)
		actual, e := read(filepath.Join("/etc/systemd/system", name), 256<<10)
		if e != nil || !bytes.Equal(actual, expected) {
			return nil, errors.New("installed Core/progress unit contract differs")
		}
		want, e := verifyRecoveryInstallerContract("/", name)
		if e != nil {
			return nil, e
		}
		dropIns, e := RunCommand(context.Background(), "/usr/bin/systemctl", "show", name, "-p", "DropInPaths", "--value")
		if e != nil || strings.TrimSpace(dropIns) != want {
			return nil, errors.New("effective Core/progress overrides differ from the installed contract")
		}
	}
	if !bytes.Contains(mustRecoveryCoreUnit(read, current), []byte("ConditionPathExists=!"+recoveryActivePath)) {
		return nil, errors.New("installed Core startup protection is missing")
	}
	keep = true
	return lock, nil
}

func mustRecoveryCoreUnit(read func(string, int64) ([]byte, error), current string) []byte {
	b, _ := read(filepath.Join(current, "systemd/panel.service"), 256<<10)
	return b
}

func verifyRecoveryWorkerBootProgress(ctx context.Context) error {
	state, e := RunCommand(ctx, "/usr/bin/systemctl", "is-enabled", recoveryProgressUnit)
	if e != nil || strings.TrimSpace(state) != "enabled" {
		return errors.New("installed recovery progress must be enabled before a protected restore")
	}
	return nil
}
