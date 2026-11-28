//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"local/panel/internal/core"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const recoveryProgressUnit = "panel-recovery-progress.service"

func requireIndependentRecoveryUnit(ctx context.Context, unit string) error {
	if os.Geteuid() != 0 {
		return errors.New("recovery service requires root")
	}
	groups, e := os.ReadFile("/proc/self/cgroup")
	if e != nil {
		return e
	}
	found := false
	for _, line := range strings.Split(string(groups), "\n") {
		if strings.HasSuffix(line, "/"+unit) {
			found = true
		}
	}
	pid, e := RunCommand(ctx, "/usr/bin/systemctl", "show", unit, "-p", "MainPID", "--value")
	if !found || e != nil || strings.TrimSpace(pid) != strconv.Itoa(os.Getpid()) {
		return errors.New("recovery service is not independently owned by its fixed systemd unit")
	}
	return nil
}

// This separate process has no passphrase and no mutation endpoint. A worker
// SIGKILL or a reboot leaves the startup marker and the read-only service intact.
func ServeRecoveryProgress(ctx context.Context) error {
	if e := requireIndependentRecoveryUnit(ctx, recoveryProgressUnit); e != nil {
		return e
	}
	s := gatewayRootService()
	if e := requireRecoveryCoreStopped(ctx); e != nil {
		return e
	}
	return s.serveProtectedRecoveryProgressAt(ctx, "127.0.0.1:19100")
}

func (s *Service) serveProtectedRecoveryProgressAt(ctx context.Context, address string) error {
	var marker recoveryActiveReceipt
	if e := readRecoveryStrictJSON(s.systemPath(recoveryActivePath), 1024, &marker); e != nil {
		return e
	}
	if marker.Format != "panel-recovery-active-v1" || !core.ValidID(marker.ImportID) || !wafLogDigestValid(marker.SnapshotSHA256) {
		return errors.New("invalid protected recovery identity")
	}
	p, e := startRecoveryLoopbackProgressReader(address, func(c context.Context, id, token string) (core.RecoveryRunStatus, error) {
		if id != marker.ImportID {
			return core.RecoveryRunStatus{}, errors.New("unknown active recovery")
		}
		v, e := s.readRecoveryControl(id)
		if e != nil || v.SnapshotSHA256 != marker.SnapshotSHA256 {
			return core.RecoveryRunStatus{}, errors.New("active recovery control differs")
		}
		return s.recoveryProgress(c, id, token)
	})
	if e != nil {
		return e
	}
	defer p.close()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(24 * time.Hour):
		return errors.New("recovery progress service lease ended")
	}
}

func startManagedRecoveryProgress(ctx context.Context, id, token string) error {
	if _, e := RunCommand(ctx, "/usr/bin/systemctl", "start", "--", recoveryProgressUnit); e != nil {
		return e
	}
	client := &http.Client{Timeout: time.Second}
	defer client.CloseIdleConnections()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		r, e := client.Get("http://127.0.0.1:19100/api/recovery-progress/" + id + "/" + token)
		if e == nil {
			io.Copy(io.Discard, io.LimitReader(r.Body, 16385))
			r.Body.Close()
			if r.StatusCode == 200 {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errors.New("independent read-only recovery progress did not become ready")
}

func stopManagedRecoveryProgress(ctx context.Context) error {
	if _, e := RunCommand(ctx, "/usr/bin/systemctl", "stop", "--", recoveryProgressUnit); e != nil {
		return e
	}
	p, e := RunCommand(ctx, "/usr/bin/systemctl", "show", recoveryProgressUnit, "-p", "MainPID", "-p", "ControlPID", "-p", "ActiveState")
	if e != nil || !strings.Contains(p, "MainPID=0\n") || !strings.Contains(p, "ControlPID=0\n") || !strings.Contains(p, "ActiveState=inactive\n") {
		return errors.New("read-only progress has not released the Core port")
	}
	return nil
}
