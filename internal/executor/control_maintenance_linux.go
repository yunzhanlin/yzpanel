//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const controlMaintenanceLock = "control-maintenance.lock"

// Lock order: installed-release SH -> maintenance EX -> firewall/security ->
// SSH transaction. The installer takes release EX before maintenance EX.
// No request may supply a lock path, executable, or filesystem root.
func (s *Service) controlMaintenanceLease() (*os.File, error) {
	parent, e := openSSHTrusted("/", s.Config.StateDir, true)
	if e != nil {
		return nil, e
	}
	defer unix.Close(parent)
	fd, e := unix.Openat(parent, controlMaintenanceLock, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "control maintenance lease")
	var initial, a, b unix.Stat_t
	if unix.Fstat(fd, &initial) != nil || initial.Mode&unix.S_IFMT != unix.S_IFREG || initial.Mode&07777 != 0600 || initial.Uid != 0 || initial.Nlink != 1 || initial.Size != 0 {
		f.Close()
		return nil, errors.New("unsafe control maintenance lease")
	}
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("SSH、备份、恢复或安装维护正在执行，请先核对原任务")
	}
	if unix.Fstat(fd, &a) != nil || unix.Fstatat(parent, controlMaintenanceLock, &b, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameRecoveryStageSource(initial, a) || !sameRecoveryStageSource(a, b) {
		f.Close()
		return nil, errors.New("control maintenance lease changed")
	}
	if e = unix.Fsync(parent); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

// Retained markers bridge process death and lock handoff. Existence, including
// a broken link or malformed record, fails closed. Only an authenticated restore
// worker may resume its exact original active marker; it must still verify the
// bundle and coordinator before mutating data.
func (s *Service) controlMaintenanceAdmission(restoreID, snapshot string) error {
	if restoreID != "" || snapshot != "" {
		if !core.ValidID(restoreID) || !wafLogDigestValid(snapshot) {
			return errors.New("invalid original recovery identity")
		}
	}
	root := s.Config.SystemRoot
	if root == "" {
		root = "/"
	}
	for _, name := range []string{"/var/lib/panel-installer/writing", "/var/lib/panel-installer/website.json", "/var/lib/panel-installer/first.json"} {
		if e := maintenanceMarkerAbsent(root, name); e != nil {
			return e
		}
	}
	fd, e := openSSHTrusted(root, recoveryActivePath, false)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return errors.New("恢复启动保护记录不可核对，保留原现场")
	}
	f := os.NewFile(uintptr(fd), "recovery startup marker")
	defer f.Close()
	if restoreID == "" || !wafLogDigestValid(snapshot) {
		return errors.New("存在未完成的恢复，请先续接原任务")
	}
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&07777 != 0600 || before.Size < 1 || before.Size > 1024 {
		return errors.New("unsafe retained recovery marker")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 1025))
	var have recoveryActiveReceipt
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if e != nil || validateWAFRotationJSONShape(raw) != nil || d.Decode(&have) != nil || d.Decode(new(any)) != io.EOF || have != (recoveryActiveReceipt{"panel-recovery-active-v1", restoreID, snapshot}) || unix.Fstat(fd, &after) != nil || !sameRecoveryStageSource(before, after) {
		return errors.New("恢复启动保护记录不属于原任务，保留原现场")
	}
	other, e := openSSHTrusted(root, recoveryActivePath, false)
	if e != nil {
		return e
	}
	defer unix.Close(other)
	var named unix.Stat_t
	if unix.Fstat(other, &named) != nil || !sameRecoveryStageSource(after, named) {
		return errors.New("retained recovery marker was replaced")
	}
	return nil
}

func maintenanceMarkerAbsent(root, path string) error {
	// Pin existing ancestors even when the leaf is absent. A missing component
	// is safe; a link, foreign owner or writable ancestor is not.
	parent := filepath.Dir(path)
	fd, e := openSSHTrusted(root, parent, true)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	e = unix.Fstatat(fd, filepath.Base(path), &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(e, unix.ENOENT) {
		return nil
	}
	if e != nil {
		return e
	}
	return errors.New("存在未完成的安装或更新，请先恢复原任务")
}

// The pending SSH receipt survives the prepare->independent-helper handoff.
// A backup or restore holds this lease until publication/handoff is complete.
func (s *Service) backupRestoreMaintenanceLease(restoreID, snapshot string) (*os.File, error) {
	f, e := s.controlMaintenanceLease()
	if e != nil {
		return nil, e
	}
	if e = s.controlMaintenanceAdmission(restoreID, snapshot); e == nil {
		e = s.checkSSHChanges()
	}
	if e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
