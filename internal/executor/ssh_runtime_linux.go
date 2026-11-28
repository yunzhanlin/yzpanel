//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"local/panel/internal/core"
	"os"
	"strings"
	"time"
)

// Debian's inactive ssh.service removes its RuntimeDirectory. With ssh.socket
// still listening, sshd -T cannot read the effective config until /run/sshd is
// present. Prepare only that fixed prerequisite; never start SSH or modify its
// config in order to inspect the socket's effective configuration.
func (s *Service) sshEffectiveConfiguration(ctx context.Context) (string, error) {
	out, err := s.Config.Run(ctx, "/usr/sbin/sshd", "-T")
	if err == nil || !strings.Contains(err.Error(), "Missing privilege separation directory: /run/sshd") {
		return out, err
	}
	state, stateErr := s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "ssh.socket")
	if stateErr != nil || strings.TrimSpace(state) != "active" {
		return out, err
	}
	if err = prepareSocketSSHRuntimeForReader(ctx, s.Config.Run, s.systemPath("/run"), prepareSocketSSHRuntime); err != nil {
		return "", fmt.Errorf("SSH 套接字运行目录不可安全准备: %w", err)
	}
	return s.Config.Run(ctx, "/usr/sbin/sshd", "-T")
}

// Keep the long-running executor's read-only /run mount. Only EROFS delegates
// this fixed prerequisite to a short-lived, restricted host namespace helper.
func prepareSocketSSHRuntimeForReader(ctx context.Context, run Command, parent string, prepare func(string) error) error {
	err := prepare(parent)
	if !errors.Is(err, unix.EROFS) {
		return err
	}
	if parent != "/run" {
		return err
	}
	_, err = run(ctx, "/usr/bin/systemd-run", sshRuntimePreparationArgs()...)
	return err
}

func sshRuntimePreparationArgs() []string {
	return []string{"--quiet", "--wait", "--pipe", "--collect", "--unit=panel-ssh-runtime-prepare", "--service-type=oneshot", "--property=User=root", "--property=UMask=0027", "--property=NoNewPrivileges=true", "--property=PrivateTmp=true", "--property=ProtectHome=true", "--property=ProtectSystem=strict", "--property=ReadWritePaths=/run", "--property=RestrictAddressFamilies=AF_UNIX", "--property=CapabilityBoundingSet=", "--property=ProtectKernelTunables=true", "--property=ProtectKernelModules=true", "--property=ProtectControlGroups=true", "--property=RestrictNamespaces=true", "--property=TimeoutStartSec=10s", "--", "/opt/panel/current/bin/panel-executor", "--prepare-ssh-socket-runtime"}
}

// PrepareSSHSocketRuntime accepts no path or service input. The CLI rejects
// additional flags before calling it, and the helper rechecks the active socket.
func PrepareSSHSocketRuntime() error {
	if os.Geteuid() != 0 {
		return errors.New("SSH 运行目录准备要求 root")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return prepareSSHSocketRuntimeStandalone(ctx, RunCommand, "/run")
}

func prepareSSHSocketRuntimeStandalone(ctx context.Context, run Command, parent string) error {
	state, err := run(ctx, "/usr/bin/systemctl", "is-active", "ssh.socket")
	if err != nil || strings.TrimSpace(state) != "active" {
		return errors.New("SSH Socket 未运行，拒绝准备运行目录")
	}
	return prepareSocketSSHRuntime(parent)
}

func prepareSocketSSHRuntime(parent string) error {
	fd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	trusted := func(fd int) error {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		if st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o022 != 0 {
			return errors.New("目录须由 root 所有且不可由组或其他用户写入")
		}
		return nil
	}
	if err = trusted(fd); err != nil {
		return err
	}
	err = unix.Mkdirat(fd, "sshd", 0o755)
	created := err == nil
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	child, err := unix.Openat(fd, "sshd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(child)
	if err = trusted(child); err != nil {
		return err
	}
	if created {
		// Only our newly created directory is adjusted. Existing private modes,
		// links, ownership and files are never repaired or overwritten.
		return unix.Fchmod(child, 0o755)
	}
	return nil
}

func (s *Service) sshStatus(ctx context.Context) (core.SSHStatus, error) {
	out, err := s.sshEffectiveConfiguration(ctx)
	if err != nil {
		return core.SSHStatus{}, err
	}
	status := parseSSHD(out)
	_, err = s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "--quiet", "ssh.service")
	status.Active = err == nil
	_, err = s.Config.Run(ctx, "/usr/bin/systemctl", "is-enabled", "--quiet", "ssh.service")
	status.Enabled = err == nil
	if !status.Active {
		state, stateErr := s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "ssh.socket")
		if stateErr == nil && strings.TrimSpace(state) == "active" && s.verifyIntrusionSSHListeners(ctx, status.Ports) == nil {
			status.Active = true
			if !status.Enabled {
				_, err = s.Config.Run(ctx, "/usr/bin/systemctl", "is-enabled", "--quiet", "ssh.socket")
				status.Enabled = err == nil
			}
		}
	}
	if !status.Active {
		status.Warnings = append(status.Warnings, "SSH 服务当前未运行")
	}
	return status, nil
}
