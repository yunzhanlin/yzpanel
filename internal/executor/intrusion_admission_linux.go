//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"local/panel/internal/core"
)

func intrusionAdmissionDirectory(info os.FileInfo) bool {
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.IsDir() && owner.Uid == uint32(os.Geteuid()) && info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 && info.Mode().Perm()&0022 == 0 && info.Mode().Perm()&0700 == 0700
}

// Presence, not JSON validity, is the mutation latch. Open only directories;
// never open a pending FIFO/link/device, create state, or repair permissions.
// Missing is accepted only after every existing named ancestor is trusted and
// the complete observed chain (including the absent component) is rechecked.
func (s *Service) intrusionPendingAdmission() error {
	return s.intrusionPendingAdmissionContext(context.Background())
}

func (s *Service) intrusionPendingAdmissionContext(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if err := s.intrusionFactoryTransitionPendingContext(ctx); err != nil {
		return err
	}
	if err := s.intrusionMigrationLaunchAdmissionContext(ctx); err != nil {
		return err
	}
	anchor := s.Config.SecurityDir
	if !filepath.IsAbs(anchor) || filepath.Clean(anchor) != anchor || anchor == "/" || len(anchor) > 4096 {
		return errors.New("防入侵事务目录身份未知，未开放修改")
	}
	parts := strings.Split(strings.TrimPrefix(anchor, "/"), "/")
	if len(parts) > 64 {
		return errors.New("防入侵事务目录超过固定边界")
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer func() { root.Close() }()
	info, err := root.Stat(".")
	if err != nil || !intrusionAdmissionDirectory(info) {
		return errors.New("防入侵事务根目录无法核对")
	}
	reader := intrusionUpgradeReader{ctx: ctx, root: "/", snapshots: []intrusionUpgradeSnapshot{{path: "/", info: info}}}
	current := "/"
	for _, part := range parts {
		if e := ctx.Err(); e != nil {
			return e
		}
		next := filepath.Join(current, part)
		info, err := root.Lstat(part)
		if errors.Is(err, os.ErrNotExist) {
			reader.snapshots = append(reader.snapshots, intrusionUpgradeSnapshot{path: next})
			return reader.unchanged()
		}
		if err != nil || !intrusionAdmissionDirectory(info) {
			return errors.New("防入侵事务父目录不可信，未当作缺失或修复")
		}
		reader.snapshots = append(reader.snapshots, intrusionUpgradeSnapshot{path: next, info: info})
		child, err := root.OpenRoot(part)
		if err != nil {
			return err
		}
		opened, err := child.Stat(".")
		if err != nil || !intrusionUpgradeSame(info, opened) {
			child.Close()
			return errors.New("防入侵事务目录在打开期间改变")
		}
		root.Close()
		root = child
		current = next
	}
	_, err = root.Lstat(intrusionPendingName)
	if err == nil {
		return errors.New("防入侵原事务尚未闭合，须核对原任务和完整摘要后恢复")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return errors.New("防入侵原事务权限或状态未知，未开放修改")
	}
	reader.snapshots = append(reader.snapshots, intrusionUpgradeSnapshot{path: filepath.Join(anchor, intrusionPendingName)})
	if _, err = s.intrusionJournalInventoryReadContext(ctx); err != nil {
		return errors.New("防入侵原事务历史不完整或未知，未开放修改")
	}
	return reader.unchanged()
}

// The only exception is the fixed original-job controller, which subsequently
// takes the intrusion EX lock and validates its exact immutable plan/digest.
// No request option or Config flag can bypass shared admission. Keep this
// lease inside the controller so direct update/recovery callers cannot omit it.
func (s *Service) lockIntrusionCompatibility(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tx, err := s.lockSecurityRecovery(true)
	if err != nil {
		return nil, err
	}
	if err = s.sshPendingAdmission(); err == nil {
		err = tx.legacyAdmission()
	}
	if err == nil {
		err = s.hardeningPendingAdmission()
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		tx.close()
		return nil, err
	}
	return tx.close, nil
}

func (s *Service) securityJournalsPendingAdmission() error {
	if err := s.intrusionPendingAdmission(); err != nil {
		return err
	}
	return s.hardeningPendingAdmission()
}

// A fixed, read-only installer admission entry. Its separate flag lets the
// installer require an installed executable which understands startup history.
func CheckIntrusionStartupHistory() error {
	if os.Geteuid() != 0 {
		return errors.New("intrusion startup history check requires root")
	}
	return New(Config{StateDir: "/var/lib/panel-executor"}).intrusionPendingAdmission()
}

// The distinct flag is a capability check for installers. An older executable
// may understand startup archives while silently ignoring helper launches.
func CheckIntrusionMigrationHistory() error {
	return CheckIntrusionStartupHistory()
}

// A separate capability for the fixed StateDir retirement and security
// closure inventories. Older startup/migration flags cannot attest to them.
// It is root-only, read-only and accepts no caller-selected root or action.
func CheckIntrusionFactoryRetirement() error {
	return CheckIntrusionStartupHistory()
}

func (s *Service) applyIntrusionPendingPage(page *core.SecurityRecoveryPage) {
	if page.Blocked || page.State != "ready" {
		return
	}
	if err := s.intrusionPendingAdmission(); err != nil {
		page.Blocked = true
		page.State = "needs_attention"
		page.Detail = "防入侵原事务或记录尚未完整核对；请打开防入侵工作区，按原任务和摘要恢复"
	}
}
