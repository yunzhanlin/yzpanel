//go:build linux

package executor

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestRecoveryActiveGuardRetainedAcrossHandleAndForeignChanges(t *testing.T) {
	s, v, _ := recoveryProgressFixture(t)
	p := s.systemPath(recoveryActivePath)
	g, e := s.armRecoveryActiveGuard(v.Status.ID, v.SnapshotSHA256)
	if e != nil {
		t.Fatal(e)
	}
	g.close()
	before, _ := os.Stat(p)
	if _, e = s.armRecoveryActiveGuard(core.ID(), v.SnapshotSHA256); e == nil {
		t.Fatal("foreign task adopted marker")
	}
	if _, e = s.armRecoveryActiveGuard(v.Status.ID, strings.Repeat("e", 64)); e == nil {
		t.Fatal("foreign snapshot adopted marker")
	}
	g, e = s.armRecoveryActiveGuard(v.Status.ID, v.SnapshotSHA256)
	if e != nil {
		t.Fatal(e)
	}
	after, _ := os.Stat(p)
	if !os.SameFile(before, after) || before.ModTime() != after.ModTime() {
		t.Fatal("continuation rewrote startup guard")
	}
	if e = g.clear(); e != nil {
		t.Fatal(e)
	}
	g.close()
	if _, e = os.Lstat(p); !os.IsNotExist(e) {
		t.Fatal("authenticated marker not cleared", e)
	}
	for _, kind := range []string{"replacement", "contents", "hardlink", "symlink", "mode", "torn"} {
		t.Run(kind, func(t *testing.T) {
			s, v, _ := recoveryProgressFixture(t)
			p := s.systemPath(recoveryActivePath)
			g, e := s.armRecoveryActiveGuard(v.Status.ID, v.SnapshotSHA256)
			if e != nil {
				t.Fatal(e)
			}
			defer g.close()
			raw, _ := os.ReadFile(p)
			switch kind {
			case "replacement":
				if e = os.Rename(p, p+".original"); e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(p, raw, 0600); e != nil {
					t.Fatal(e)
				}
			case "contents":
				if e = os.WriteFile(p, bytes.Repeat([]byte("x"), len(raw)), 0600); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e = os.Link(p, filepath.Join(t.TempDir(), "link")); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e = os.Rename(p, p+".original"); e != nil {
					t.Fatal(e)
				}
				if e = os.Symlink(p+".original", p); e != nil {
					t.Fatal(e)
				}
			case "mode":
				if e = os.Chmod(p, 0644); e != nil {
					t.Fatal(e)
				}
			case "torn":
				if e = os.WriteFile(p, nil, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if e = g.clear(); e == nil {
				t.Fatal("changed marker cleared")
			}
			if _, e = os.Lstat(p); e != nil {
				t.Fatal("foreign material removed", e)
			}
			// A byte-identical replacement is rejected by this old handle. A new
			// authenticated continuation may open it; malformed/link inputs may not.
			if kind != "replacement" {
				if next, e := s.armRecoveryActiveGuard(v.Status.ID, v.SnapshotSHA256); e == nil {
					next.close()
					t.Fatal("unsafe marker adopted")
				}
			}
		})
	}
}

func TestRecoveryActiveGuardActualSystemdCondition(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("PANEL_M273_REAL_WORKER") != "1" {
		t.Skip("explicit isolated systemd guard acceptance required")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-precheck585-clean-debian12" {
		t.Fatal("unexpected guard probe host")
	}
	// This owned fixture and its unit use a separate path. The installed Core
	// and its real recovery-active marker are never changed by this probe.
	base := "/var/lib/panel-executor/m273-guard-tests"
	if e := os.MkdirAll(base, 0700); e != nil {
		t.Fatal(e)
	}
	work, e := os.MkdirTemp(base, "owned-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(work)
	marker := filepath.Join(work, "recovery-active")
	if e = os.WriteFile(marker, []byte("owned fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	unit := "panel-recovery-m273-guard-" + core.ID() + ".service"
	path := filepath.Join("/run/systemd/system", unit)
	data := []byte("[Unit]\nConditionPathExists=!" + marker + "\n[Service]\nType=simple\nExecStart=/usr/bin/sleep infinity\n")
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.Write(data); e != nil {
		f.Close()
		t.Fatal(e)
	}
	f.Sync()
	before, _ := f.Stat()
	f.Close()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		RunCommand(ctx, "/usr/bin/systemctl", "stop", "--", unit)
		now, e := os.Lstat(path)
		body, re := os.ReadFile(path)
		if e != nil || re != nil || !os.SameFile(before, now) || !bytes.Equal(body, data) {
			t.Error("owned guard unit changed; retained")
			return
		}
		if e = os.Remove(path); e != nil {
			t.Error(e)
		}
		if _, e = RunCommand(ctx, "/usr/bin/systemctl", "daemon-reload"); e != nil {
			t.Error(e)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, e = RunCommand(ctx, "/usr/bin/systemctl", "daemon-reload"); e != nil {
		t.Fatal(e)
	}
	if _, e = RunCommand(ctx, "/usr/bin/systemctl", "start", "--", unit); e != nil {
		t.Fatal(e)
	}
	condition, e := RunCommand(ctx, "/usr/bin/systemctl", "show", unit, "-p", "ConditionResult", "--value")
	if e != nil || strings.TrimSpace(condition) != "no" {
		t.Fatal("guard did not block unit", e)
	}
	pid, e := RunCommand(ctx, "/usr/bin/systemctl", "show", unit, "-p", "MainPID", "--value")
	if e != nil || strings.TrimSpace(pid) != "0" {
		t.Fatal("blocked unit acquired process", e)
	}
	if e = os.Remove(marker); e != nil {
		t.Fatal(e)
	}
	if _, e = RunCommand(ctx, "/usr/bin/systemctl", "start", "--", unit); e != nil {
		t.Fatal(e)
	}
	pid, e = RunCommand(ctx, "/usr/bin/systemctl", "show", unit, "-p", "MainPID", "--value")
	if e != nil || strings.TrimSpace(pid) == "0" {
		t.Fatal("released guard did not allow unit", e)
	}
	t.Log("owned systemd unit remained without a process while marker existed; clearing marker allowed startup")
}
