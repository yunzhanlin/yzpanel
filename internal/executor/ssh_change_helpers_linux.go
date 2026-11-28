//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func publicSSHChange(r sshChangeReceipt) core.SSHChangeStatus {
	status := core.SSHChangeStatus{ID: r.ID, Phase: r.Phase, Pending: !sshChangeTerminal(r.Phase), Deadline: r.Deadline, Settings: &r.Desired, Owner: r.Actor, ProofReady: r.LoginProof != nil && validSSHLoginProof(r, *r.LoginProof), UpdatedAt: r.UpdatedAt, SourceRevision: r.SourceRevision}
	if r.Phase == "pending_login" && sshConfirmationOpen(r) {
		status.ConfirmationCommand = "sudo /opt/panel/current/bin/panel-executor --ssh-confirm-login " + r.ID
	}
	return status
}

func (s *Service) sshChangeStatus() (core.SSHChangeStatus, error) {
	root, err := s.sshChangeRoot(false)
	if errors.Is(err, os.ErrNotExist) {
		return core.SSHChangeStatus{Phase: "none"}, nil
	}
	if err != nil {
		return core.SSHChangeStatus{}, err
	}
	defer root.Close()
	t := &sshChangeTransaction{s: s, root: root}
	r, err := t.read("current.json")
	if errors.Is(err, os.ErrNotExist) {
		return core.SSHChangeStatus{Phase: "none"}, nil
	}
	if err != nil {
		return core.SSHChangeStatus{}, err
	}
	return publicSSHChange(r), nil
}

func (s *Service) checkSSHChanges() error {
	root, err := s.sshChangeRoot(false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	lock, err := openSecurityLeaf(root, "operation.lock", os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil {
		return err
	}
	if err := securityEntry(info, false, true); err != nil {
		return err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		return errors.New("SSH 变更写入者仍在运行")
	}
	t := &sshChangeTransaction{s: s, root: root}
	r, err := t.read("current.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !sshChangeTerminal(r.Phase) {
		return errors.New("SSH 变更尚未确认或恢复，暂不能备份、恢复或更新执行程序")
	}
	return nil
}

// Called while holding the existing firewall/security mutation lock. Missing
// state is a read-only fast path; an existing link, live writer or unfinished
// receipt is never treated as an empty transaction directory.
func (s *Service) sshPendingAdmission() error {
	_, err := os.Lstat(filepath.Join(s.Config.StateDir, "ssh-config-changes"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.checkSSHChanges()
}

func sshRecoveryDue(r sshChangeReceipt, boot string, nowBoot int64, now time.Time) bool {
	if sshChangeTerminal(r.Phase) {
		return false
	}
	if r.Phase == "applying" || r.Phase == "committing" || r.Phase == "rolling_back" || r.Phase == "needs_attention" {
		return true
	}
	return r.BootID != "" && r.BootID != boot || now.Unix() >= r.Deadline || r.ArmedBootNS > 0 && (nowBoot < r.ArmedBootNS || nowBoot-r.ArmedBootNS >= int64(sshConfirmationSeconds)*int64(time.Second))
}

// A free transaction lock plus an intermediate write phase proves the original
// writer ended. A pending login in the same boot remains untouched until its
// real wall/boot-time budget expires. Boot recovery never starts an inactive SSH.
func (s *Service) recoverSSHChanges(ctx context.Context) error {
	t, err := s.lockSSHChange(false)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.EWOULDBLOCK) {
		return nil
	}
	if err != nil {
		return err
	}
	defer t.close()
	r, err := t.read("current.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	t.receipt = r
	boot, now, err := sshBootStamp()
	if err != nil {
		return err
	}
	if !sshRecoveryDue(r, boot, now, time.Now()) {
		return nil
	}
	bootRecovery := r.BootID != "" && r.BootID != boot
	if err := t.verifySSHProtection(ctx, bootRecovery); err != nil {
		_ = t.save("needs_attention")
		return err
	}
	if err := t.restoreSSHFiles(); err != nil {
		return err
	}
	stage, err := s.sshStageRoot(r.ID, false)
	if err != nil {
		return err
	}
	defer stage.Close()
	if err := t.exchangeSSHProtection(stage, "before"); err != nil {
		return err
	}
	state, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "ssh.service", "--property=ActiveState", "--value")
	if err != nil {
		return errors.New("无法核对恢复时 SSH 服务状态")
	}
	switch strings.TrimSpace(state) {
	case "active":
		if err := t.reload(ctx, r.Original); err != nil {
			return err
		}
	case "inactive", "failed":
		// This is the fixed short-lived host helper, before SSH startup. The
		// long-lived executor retains its read-only /run and /etc/ssh mounts.
		if err := prepareSocketSSHRuntime(s.systemPath("/run")); err != nil {
			return err
		}
		if err := t.checkEffective(ctx, r.Original); err != nil {
			return err
		}
	default:
		return errors.New("SSH 服务正在切换状态，保留原恢复记录")
	}
	if err := t.reloadSSHProtection(ctx, r.Original.Ports, bootRecovery); err != nil {
		return err
	}
	if err := t.save("rolled_back"); err != nil {
		return err
	}
	_ = t.timer(ctx, false)
	return nil
}

// The production CLI accepts a fixed operation and ID only. Neither HTTP nor
// environment variables can redirect the service root, journal or executable.
func RunSSHChangeHelper(ctx context.Context, operation, id string) (core.SSHChangeStatus, error) {
	var none core.SSHChangeStatus
	if os.Geteuid() != 0 {
		return none, errors.New("SSH 管理助手要求 root")
	}
	if operation != "check" && operation != "recover" && !core.ValidID(id) {
		return none, errors.New("SSH 变更标识无效")
	}
	if (operation == "check" || operation == "recover") && id != "" {
		return none, errors.New("SSH 恢复检查不接受变更或路径参数")
	}
	s := New(Config{SystemRoot: "/", StateDir: "/var/lib/panel-executor"})
	// The installer's checker runs while it owns release EX and maintenance EX.
	// It must remain read-only and must not recursively acquire either lease.
	if operation == "check" {
		if err := s.checkSSHChanges(); err != nil {
			return none, err
		}
		return s.sshChangeStatus()
	}
	if operation != "apply" && operation != "prove" && operation != "rollback" && operation != "commit" && operation != "recover" {
		return none, errors.New("不支持的 SSH 管理操作")
	}
	if operation == "recover" {
		status, err := s.sshChangeStatus()
		if err != nil {
			return none, err
		}
		if status.Phase == "none" || !status.Pending {
			return status, nil
		}
	}
	lease, err := installedExecutorLease()
	if err != nil {
		return none, err
	}
	defer lease.Close()
	maintenance, err := s.controlMaintenanceLease()
	if err != nil {
		return none, err
	}
	defer maintenance.Close()
	if err = s.controlMaintenanceAdmission("", ""); err != nil {
		return none, err
	}
	var r sshChangeReceipt
	switch operation {
	case "apply":
		r, err = s.applyPreparedSSHChange(ctx, id)
	case "prove":
		r, err = s.recordSSHLoginProof(ctx, id)
	case "rollback":
		r, err = s.rollbackSSHChange(ctx, id)
	case "commit":
		current, e := s.sshChangeStatus()
		if e != nil {
			return none, e
		}
		if current.ID != id {
			return none, errors.New("SSH 变更记录不匹配")
		}
		r, err = s.commitSSHChange(ctx, id, current.Owner)
	case "recover":
		err = s.recoverSSHChanges(ctx)
	default:
		return none, errors.New("不支持的 SSH 管理操作")
	}
	if err != nil {
		return none, err
	}
	if r.ID != "" {
		return publicSSHChange(r), nil
	}
	return s.sshChangeStatus()
}
