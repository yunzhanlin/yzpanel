//go:build linux

package executor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

// Explicitly opt in only on the isolated Debian acceptance guest. This test
// creates its own uniquely named unit, never the production panel/nginx units.
func TestRecoveryServiceActualOwnedIntent(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("PANEL_M272_REAL_SERVICE") != "1" {
		t.Skip("explicit isolated root systemd probe required")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-precheck585-clean-debian12" {
		t.Fatal("unexpected real-service probe host")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	unit := "panel-recovery-m272-" + core.ID() + ".service"
	path := filepath.Join("/etc/systemd/system", unit)
	data := []byte("[Unit]\nDescription=Owned M272 recovery acceptance\n[Service]\nType=simple\nExecStart=/usr/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Sync()
	before, _ := f.Stat()
	f.Close()
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		RunCommand(cleanup, "/usr/bin/systemctl", "stop", "--", unit)
		RunCommand(cleanup, "/usr/bin/systemctl", "disable", "--", unit)
		now, e := os.Lstat(path)
		body, readErr := os.ReadFile(path)
		if e != nil || readErr != nil || !os.SameFile(before, now) || string(body) != string(data) {
			t.Error("owned unit changed, retained for inspection")
			return
		}
		if e = os.Remove(path); e != nil {
			t.Error(e)
		}
		if _, e = RunCommand(cleanup, "/usr/bin/systemctl", "daemon-reload"); e != nil {
			t.Error(e)
		}
	}()
	if _, err = RunCommand(ctx, "/usr/bin/systemctl", "daemon-reload"); err != nil {
		t.Fatal(err)
	}
	spec := systemServiceSpec{Unit: unit, Kind: "foundation"}
	for _, want := range []systemServiceState{{systemServiceSpec: spec, Present: true, ActiveState: "inactive", SubState: "dead", Startup: "enabled"}, {systemServiceSpec: spec, Present: true, ActiveState: "inactive", SubState: "dead", Startup: "enabled-runtime"}, {systemServiceSpec: spec, Present: true, ActiveState: "inactive", SubState: "dead", Startup: "enabled"}, {systemServiceSpec: spec, Present: true, ActiveState: "active", SubState: "running", Startup: "disabled"}, {systemServiceSpec: spec, Present: true, ActiveState: "inactive", SubState: "dead", Startup: "disabled"}} {
		if err = reconcileRecoveryService(ctx, want, RunCommand); err != nil {
			t.Fatal(want, err)
		}
		actual, e := observeRecoveryService(ctx, RunCommand, spec)
		if e != nil || actual != want {
			t.Fatal(actual, want, e)
		}
		pid, e := RunCommand(ctx, "/usr/bin/systemctl", "show", unit, "-p", "MainPID", "--value")
		if e != nil {
			t.Fatal(e)
		}
		if err = reconcileRecoveryService(ctx, want, RunCommand); err != nil {
			t.Fatal(err)
		}
		after, e := RunCommand(ctx, "/usr/bin/systemctl", "show", unit, "-p", "MainPID", "--value")
		if e != nil || after != pid {
			t.Fatal("idempotent intent replay restarted owned service", pid, after, e)
		}
		if want.ActiveState == "active" && strings.TrimSpace(pid) == "0" {
			t.Fatal("active owned probe has no process")
		}
		t.Log(fmt.Sprintf("owned service actual startup=%s active=%s; idempotent PID preserved", want.Startup, want.ActiveState))
	}
}
