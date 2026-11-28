//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Explicit opt-in on an isolated systemd host. This uses its own exclusive unit
// and temporary binding; it does not replace any application's PHP pool.
func TestPHPPoolRetirementRealSlowSystemdStop(t *testing.T) {
	if os.Getenv("PANEL_PHP_POOL_SLOW_STOP_ACCEPTANCE") != "1" {
		t.Skip("isolated Linux systemd acceptance requires explicit opt-in")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root required on the isolated acceptance host")
	}
	old := core.Site{ID: core.ID(), PHPVersionID: "php-8.4.25"}
	next := old
	next.PHPVersionID = ""
	unit := poolUnit(old)
	unitPath := filepath.Join("/etc/systemd/system", unit)
	file, e := os.OpenFile(unitPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	s := New(Config{})
	t.Cleanup(func() {
		if e := s.poolCommand(context.Background(), "stop", old); e != nil {
			t.Error(e)
		}
		if e := s.poolCommand(context.Background(), "disable", old); e != nil {
			t.Error(e)
		}
		if e := s.poolStopped(context.Background(), old); e != nil {
			t.Error(e)
		}
		if e := os.Remove(unitPath); e != nil {
			t.Error(e)
		}
		if _, e := RunCommandWithTimeout(context.Background(), phpPoolCommandWait, "/usr/bin/systemctl", "daemon-reload"); e != nil {
			t.Error(e)
		}
	})
	_, e = file.WriteString("[Unit]\nDescription=Panel isolated M158 slow-stop acceptance\n[Service]\nType=simple\nExecStart=/bin/sleep 300\nExecStop=/bin/sleep 22\nTimeoutStopSec=35\nKillMode=control-group\n[Install]\nWantedBy=multi-user.target\n")
	ce := file.Close()
	if e != nil || ce != nil {
		t.Fatal(e, ce)
	}
	if _, e := RunCommandWithTimeout(context.Background(), phpPoolCommandWait, "/usr/bin/systemctl", "daemon-reload"); e != nil {
		t.Fatal(e)
	}
	if e := s.poolCommand(context.Background(), "enable", old); e != nil {
		t.Fatal(e)
	}
	if e := s.poolCommand(context.Background(), "start", old); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "binding.json")
	before, _ := json.Marshal(old)
	if e := os.WriteFile(path, before, 0600); e != nil {
		t.Fatal(e)
	}
	c, e := s.newPHPBindingChange(context.Background(), next, path)
	if e != nil {
		t.Fatal(e)
	}
	start := time.Now()
	if e := c.commit(context.Background()); e != nil {
		t.Fatal(e)
	}
	elapsed := time.Since(start)
	if elapsed < 22*time.Second || elapsed > 3*time.Minute {
		t.Fatalf("slow stop outside bounds: %v", elapsed)
	}
	intent, e := s.poolIntent(context.Background(), old)
	if e != nil || intent.active || intent.enabled {
		t.Fatal(intent, e)
	}
	if e := s.poolStopped(context.Background(), old); e != nil {
		t.Fatal(e)
	}
	actual, e := os.ReadFile(path)
	if e != nil || string(actual) != string(c.candidate.Data) {
		t.Fatal(e, string(actual))
	}
	t.Logf("actual systemd stop took %v (>20s); binding committed only after empty cgroup, inactive pool and disabled boot intent", elapsed)
}
