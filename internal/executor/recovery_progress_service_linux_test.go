//go:build linux

package executor

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestRecoveryProgressServiceOwnedChild(t *testing.T) {
	if os.Getenv("PANEL_M274_PROGRESS_CHILD") != "1" {
		return
	}
	unit := os.Getenv("PANEL_M274_PROGRESS_UNIT")
	if !strings.HasPrefix(unit, "panel-recovery-m274-progress-") {
		t.Fatal("foreign progress test unit")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	if e := requireIndependentRecoveryUnit(ctx, unit); e != nil {
		t.Fatal(e)
	}
	s := New(Config{SystemRoot: os.Getenv("PANEL_M274_PROGRESS_ROOT")})
	if e := s.serveProtectedRecoveryProgressAt(ctx, os.Getenv("PANEL_M274_PROGRESS_ADDRESS")); e != nil {
		t.Fatal(e)
	}
}

func TestRecoveryProgressActualSeparateServiceSurvivesWorkerSIGKILL(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("PANEL_M274_REAL_PROGRESS") != "1" {
		t.Skip("explicit isolated independent progress probe required")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-precheck585-clean-debian12" {
		t.Fatal("unexpected progress probe host")
	}
	s, v, token := recoveryProgressFixture(t)
	guard, e := s.armRecoveryActiveGuard(v.Status.ID, v.SnapshotSHA256)
	if e != nil {
		t.Fatal(e)
	}
	defer guard.close()
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := listener.Addr().String()
	listener.Close()
	id := core.ID()
	progress := "panel-recovery-m274-progress-" + id + ".service"
	worker := "panel-recovery-m274-worker-" + id + ".service"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	defer func() {
		c, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		for _, unit := range []string{worker, progress} {
			RunCommand(c, "/usr/bin/systemctl", "stop", "--", unit)
		}
	}()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	args := []string{"--quiet", "--collect", "--unit=" + progress, "--property=Type=exec", "--property=UMask=0077", "--setenv=PANEL_M274_PROGRESS_CHILD=1", "--setenv=PANEL_M274_PROGRESS_UNIT=" + progress, "--setenv=PANEL_M274_PROGRESS_ROOT=" + s.Config.SystemRoot, "--setenv=PANEL_M274_PROGRESS_ADDRESS=" + address, exe, "-test.run=^TestRecoveryProgressServiceOwnedChild$", "-test.timeout=90s"}
	if _, e = RunCommand(ctx, "/usr/bin/systemd-run", args...); e != nil {
		t.Fatal(e)
	}
	client := &http.Client{Timeout: time.Second}
	defer client.CloseIdleConnections()
	check := func() {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			r, e := client.Get("http://" + address + "/api/recovery-progress/" + v.Status.ID + "/" + token)
			if e == nil {
				b, _ := io.ReadAll(io.LimitReader(r.Body, 16385))
				r.Body.Close()
				if r.StatusCode == 200 && strings.Contains(string(b), v.Status.ID) {
					return
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("separate read-only progress not ready")
	}
	check()
	pid, e := RunCommand(ctx, "/usr/bin/systemctl", "show", progress, "-p", "MainPID", "--value")
	if e != nil || strings.TrimSpace(pid) == "0" {
		t.Fatal("progress has no independent process", e)
	}
	if _, e = RunCommand(ctx, "/usr/bin/systemd-run", "--quiet", "--collect", "--unit="+worker, "/usr/bin/sleep", "infinity"); e != nil {
		t.Fatal(e)
	}
	if _, e = RunCommand(ctx, "/usr/bin/systemctl", "kill", "--signal=KILL", "--", worker); e != nil {
		t.Fatal(e)
	}
	check()
	after, e := RunCommand(ctx, "/usr/bin/systemctl", "show", progress, "-p", "MainPID", "--value")
	if e != nil || after != pid {
		t.Fatal("worker death replaced or killed progress process", e)
	}
	if _, e = RunCommand(ctx, "/usr/bin/systemctl", "stop", "--", progress); e != nil {
		t.Fatal(e)
	}
	if _, e = RunCommand(ctx, "/usr/bin/systemd-run", args...); e != nil {
		t.Fatal(e)
	}
	check()
	after, e = RunCommand(ctx, "/usr/bin/systemctl", "show", progress, "-p", "MainPID", "--value")
	if e != nil || strings.TrimSpace(after) == "0" || after == pid {
		t.Fatal("progress restart did not create a fresh process", e)
	}
	if _, e = s.recoveryProgress(ctx, v.Status.ID, token); e != nil {
		t.Fatal("service restart changed original status capability", e)
	}
	t.Log("owned progress service survived separate worker SIGKILL with unchanged PID; service restart reused original private marker/status and capability")
}
