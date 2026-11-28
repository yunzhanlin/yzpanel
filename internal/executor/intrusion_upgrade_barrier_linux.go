//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// This scoped read-only component is not wired to the installer yet. Its result
// alone is not a lease or a complete program-upgrade admission decision.
type intrusionUpgradeSnapshot struct {
	path string
	info os.FileInfo
}
type intrusionUpgradeReader struct {
	ctx       context.Context
	root      string
	snapshots []intrusionUpgradeSnapshot
}

func checkIntrusionUpgradeBarrier(ctx context.Context, root string) error {
	reader := intrusionUpgradeReader{ctx: ctx, root: root}
	if err := reader.hardeningPending(); err != nil {
		return err
	}
	return reader.unchanged()
}

func intrusionUpgradeSame(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, other := b.Sys().(*syscall.Stat_t)
	return ok && other && x.Dev == y.Dev && x.Ino == y.Ino && x.Mode == y.Mode && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && x.Size == y.Size && x.Mtim == y.Mtim && x.Ctim == y.Ctim
}

func (r *intrusionUpgradeReader) unchanged() error {
	for _, snap := range r.snapshots {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		current, err := os.Lstat(snap.path)
		if snap.info == nil && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !intrusionUpgradeSame(snap.info, current) {
			return errors.New("program queue inventory changed; not a drain proof")
		}
	}
	return nil
}

func (r *intrusionUpgradeReader) hardeningPending() error {
	relative := "etc/panel/security-apps"
	root, err := r.hardeningAnchor()
	if err != nil || root == nil {
		return err
	}
	defer root.Close()
	for _, marker := range []struct{ name, label string }{{hardeningPendingName, "hardening"}, {intrusionPendingName, "intrusion"}, {intrusionBackendOperations, "intrusion backend"}, {intrusionBackendRecoveryDirectory, "intrusion backend observer"}, {intrusionBackendTicketDirectory, "intrusion ticket handoff"}, {intrusionStartupFileDirectory, "intrusion startup files"}, {intrusionStartupGateDirectory, "intrusion startup coordinator"}, {intrusionStartupProtectionDirectory, "intrusion startup native protection"}, {intrusionStartupRetiredDirectory, "intrusion startup retirement"}} {
		_, err = root.Lstat(marker.name)
		if errors.Is(err, os.ErrNotExist) {
			r.snapshots = append(r.snapshots, intrusionUpgradeSnapshot{path: filepath.Join(r.root, relative, marker.name)})
			continue
		}
		if err != nil {
			return errors.New(marker.label + " pending authority cannot be verified; upgrade refused")
		}
		return errors.New(marker.label + " transaction is pending or needs attention; upgrade refused")
	}
	return nil
}

func (r *intrusionUpgradeReader) hardeningAnchor() (*os.Root, error) {
	current := r.root
	for _, part := range []string{"etc", "panel", "security-apps"} {
		if err := r.ctx.Err(); err != nil {
			return nil, err
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			r.snapshots = append(r.snapshots, intrusionUpgradeSnapshot{path: current})
			return nil, nil
		}
		if err != nil {
			return nil, errors.New("hardening anchor cannot be verified")
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 || !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0700 != 0700 {
			return nil, errors.New("hardening shared anchor is untrusted; not repaired")
		}
		r.snapshots = append(r.snapshots, intrusionUpgradeSnapshot{current, info})
	}
	info, err := os.Lstat(current)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(current)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err != nil || !intrusionUpgradeSame(info, opened) {
		root.Close()
		return nil, errors.New("hardening anchor changed while opening")
	}
	return root, nil
}
