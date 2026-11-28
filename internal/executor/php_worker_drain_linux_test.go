//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func workerCgroupTestRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if e := os.MkdirAll(filepath.Join(root, "sys/fs/cgroup/system.slice"), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(root, "sys/fs/cgroup/cgroup.controllers"), []byte("cpu memory pids"), 0600); e != nil {
		t.Fatal(e)
	}
	return root
}

func TestPHPWorkerDrainIncludesChildrenAndRejectsUnknownState(t *testing.T) {
	for _, test := range []struct {
		name, events, after  string
		gone, linked, wantOK bool
	}{
		{"empty descendants", "populated 0\nfrozen 0", "", false, false, true},
		{"removed group", "", "", true, false, true},
		{"main exited child live", "populated 1\nfrozen 0", "", false, false, false},
		{"missing populated", "frozen 0", "", false, false, false},
		{"bad populated", "populated yes", "", false, false, false},
		{"duplicate populated", "populated 0\npopulated 0", "", false, false, false},
		{"linked events", "populated 0", "", false, true, false},
		{"systemd group missing", "populated 0", "ActiveState=inactive\nMainPID=0", false, false, false},
		{"foreign group", "populated 0", "ActiveState=inactive\nMainPID=0\nControlGroup=/other", false, false, false},
		{"main still live", "populated 0", "ActiveState=active\nMainPID=12\nControlGroup=", false, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			v := core.PHPWorker{ID: core.ID(), PHPWorkerSpec: core.PHPWorkerSpec{StopSeconds: 5}}
			root := workerCgroupTestRoot(t)
			group := "/system.slice/" + phpWorkerUnit(v.ID)
			if !test.gone {
				dir := filepath.Join(root, "sys/fs/cgroup", group)
				if e := os.MkdirAll(dir, 0755); e != nil {
					t.Fatal(e)
				}
				path := filepath.Join(dir, "cgroup.events")
				if test.linked {
					other := filepath.Join(root, "events")
					if e := os.WriteFile(other, []byte(test.events), 0600); e != nil {
						t.Fatal(e)
					}
					if e := os.Symlink(other, path); e != nil {
						t.Fatal(e)
					}
				} else if e := os.WriteFile(path, []byte(test.events), 0600); e != nil {
					t.Fatal(e)
				}
			}
			stopped, disabled := false, false
			s := New(Config{SystemRoot: root, Run: func(ctx context.Context, binary string, args ...string) (string, error) {
				if args[0] == "show" {
					if !stopped {
						return "ActiveState=active\nMainPID=12\nControlGroup=" + group, nil
					}
					if test.after != "" {
						return test.after, nil
					}
					return "ActiveState=inactive\nMainPID=0\nControlGroup=", nil
				}
				if args[0] == "disable" {
					disabled = true
					return "", nil
				}
				t.Fatal(args)
				return "", nil
			}})
			s.Config.RunWait = func(ctx context.Context, wait time.Duration, binary string, args ...string) (string, error) {
				stopped = true
				return "", nil
			}
			e := s.stopPHPWorker(context.Background(), v)
			if (e == nil) != test.wantOK || disabled != test.wantOK {
				t.Fatal("invalid drain proof", e, disabled)
			}
		})
	}
}

func TestPHPWorkerDrainBusFailureDoesNotStopOrDisable(t *testing.T) {
	s := New(Config{Run: func(ctx context.Context, binary string, args ...string) (string, error) {
		if args[0] != "show" {
			t.Fatal("mutation before inspection", strings.Join(args, " "))
		}
		return "", errors.New("bus down")
	}})
	if s.stopPHPWorker(context.Background(), core.PHPWorker{ID: core.ID()}) == nil {
		t.Fatal("unknown group accepted")
	}
}

func TestPHPWorkerDrainStopsAutoRestartGapButStillProvesCanonicalGroup(t *testing.T) {
	for _, populated := range []string{"0", "1"} {
		t.Run(populated, func(t *testing.T) {
			v := core.PHPWorker{ID: core.ID(), PHPWorkerSpec: core.PHPWorkerSpec{StopSeconds: 5}}
			root := workerCgroupTestRoot(t)
			group := "/system.slice/" + phpWorkerUnit(v.ID)
			dir := filepath.Join(root, "sys/fs/cgroup", group)
			if e := os.MkdirAll(dir, 0755); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated "+populated+"\n"), 0600); e != nil {
				t.Fatal(e)
			}
			stopped, disabled := false, false
			s := New(Config{SystemRoot: root, Run: func(ctx context.Context, binary string, args ...string) (string, error) {
				switch args[0] {
				case "show":
					if !stopped {
						return "ActiveState=activating\nMainPID=0\nControlGroup=", nil
					}
					return "ActiveState=inactive\nMainPID=0\nControlGroup=", nil
				case "disable":
					disabled = true
					return "", nil
				}
				t.Fatal(args)
				return "", nil
			}})
			s.Config.RunWait = func(ctx context.Context, wait time.Duration, binary string, args ...string) (string, error) {
				if args[0] != "stop" {
					t.Fatal(args)
				}
				stopped = true
				return "", nil
			}
			e := s.stopPHPWorker(context.Background(), v)
			if !stopped || (e == nil) != (populated == "0") || disabled != (populated == "0") {
				t.Fatal(e, stopped, disabled)
			}
		})
	}
}
