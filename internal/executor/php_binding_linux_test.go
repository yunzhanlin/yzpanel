//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type bindingPoolModel struct {
	states      map[string]phpPoolIntent
	fault       string
	old, target string
	commands    []string
}

func (m *bindingPoolModel) run(ctx context.Context, name string, args ...string) (string, error) {
	if name != "/usr/bin/systemctl" || len(args) < 2 {
		return "", errors.New("unexpected command")
	}
	unit := args[1]
	state, known := m.states[unit]
	if !known {
		return "", fmt.Errorf("foreign unit %s", unit)
	}
	switch args[0] {
	case "is-active":
		if state.active {
			return "active", nil
		}
		return "inactive", errors.New("exit 3")
	case "is-enabled":
		if state.enabled {
			return "enabled", nil
		}
		return "disabled", errors.New("exit 1")
	case "show":
		if state.active {
			return "ActiveState=active\nMainPID=12\nControlGroup=/system.slice/system-panel\\x2dphp.slice/" + unit, nil
		}
		return "ActiveState=inactive\nMainPID=0\nControlGroup=", nil
	default:
		return "", errors.New("mutation without specific deadline")
	}
}

func (m *bindingPoolModel) mutate(ctx context.Context, wait time.Duration, name string, args ...string) (string, error) {
	if wait != 120*time.Second || name != "/usr/bin/systemctl" || len(args) != 2 || (args[1] != m.old && args[1] != m.target) {
		return "", errors.New("wrong deadline or command identity")
	}
	if e := ctx.Err(); e != nil {
		return "", e
	}
	action, unit := args[0], args[1]
	m.commands = append(m.commands, action+" "+unit)
	state := m.states[unit]
	switch action {
	case "start":
		if m.fault == "restore-fails" && unit == m.old {
			return "", errors.New("restart failed")
		}
		state.active = true
	case "stop":
		if m.fault != "stop-lies" {
			state.active = false
		}
	case "enable":
		state.enabled = true
	case "disable":
		state.enabled = false
	default:
		return "", errors.New("unexpected mutation")
	}
	m.states[unit] = state
	if unit == m.old && (action == "stop" && (m.fault == "stop-partial" || m.fault == "restore-fails") || action == "disable" && m.fault == "disable-partial") {
		if m.fault != "restore-fails" {
			m.fault = ""
		}
		return "", context.DeadlineExceeded
	}
	return "", nil
}

func bindingFixture(t *testing.T, switchVersion bool) (*phpBindingChange, *bindingPoolModel, []byte) {
	t.Helper()
	old := core.Site{ID: core.ID(), PHPVersionID: "php-8.4.25"}
	next := old
	next.PHPVersionID = ""
	if switchVersion {
		next.PHPVersionID = "php-8.2.33"
	}
	raw, _ := json.Marshal(old)
	path := filepath.Join(t.TempDir(), "binding.json")
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	m := &bindingPoolModel{old: poolUnit(old), target: poolUnit(next), states: map[string]phpPoolIntent{poolUnit(old): {true, true}}}
	if switchVersion {
		m.states[poolUnit(next)] = phpPoolIntent{true, false}
	}
	s := New(Config{SystemRoot: workerCgroupTestRoot(t), Run: m.run, RunWait: m.mutate})
	if e := os.Mkdir(filepath.Join(s.Config.SystemRoot, "sys/fs/cgroup/system.slice/system-panel\\x2dphp.slice"), 0700); e != nil {
		t.Fatal(e)
	}
	c, e := s.newPHPBindingChange(context.Background(), next, path)
	if e != nil {
		t.Fatal(e)
	}
	return c, m, raw
}

func TestPHPBindingRetirementMustProveStoppedDisabledAndEmpty(t *testing.T) {
	for _, fault := range []string{"", "stop-partial", "disable-partial", "stop-lies", "child-live"} {
		t.Run(fault, func(t *testing.T) {
			c, m, before := bindingFixture(t, false)
			m.fault = fault
			if fault == "child-live" {
				dir := filepath.Join(c.s.Config.SystemRoot, "sys/fs/cgroup/system.slice/system-panel\\x2dphp.slice", m.old)
				if e := os.Mkdir(dir, 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 1"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			e := c.commit(context.Background())
			after, _ := os.ReadFile(c.path)
			if fault == "" {
				if e != nil || string(after) == string(before) || m.states[m.old] != (phpPoolIntent{}) {
					t.Fatal(e, m.states, string(after))
				}
				return
			}
			if e == nil || string(after) != string(before) {
				t.Fatal("false commit", e, string(after))
			}
			if e := c.rollback(); e != nil {
				t.Fatal(e)
			}
			if m.states[m.old] != (phpPoolIntent{true, true}) {
				t.Fatal("old pool not restored", m.states)
			}
			if fault == "child-live" || fault == "stop-lies" {
				for _, command := range m.commands {
					if command == "disable "+m.old {
						t.Fatal("disabled before drain proof")
					}
				}
			}
		})
	}
}

func TestPHPBindingRollbackRetainsFailureAndCandidateCleanup(t *testing.T) {
	c, m, before := bindingFixture(t, true)
	m.fault = "restore-fails"
	if e := c.commit(context.Background()); e == nil {
		t.Fatal("failed cleanup committed")
	}
	if e := c.rollback(); e == nil || !strings.Contains(e.Error(), "恢复失败") {
		t.Fatal(e)
	}
	if m.states[m.target] != (phpPoolIntent{}) {
		t.Fatal("candidate leaked", m.states)
	}
	after, _ := os.ReadFile(c.path)
	if string(after) != string(before) {
		t.Fatal("binding overwritten")
	}
}

func TestPHPBindingRollbackPreservesOriginallyStoppedAndDisabledIntent(t *testing.T) {
	c, m, _ := bindingFixture(t, false)
	m.states[m.old], c.oldIntent = phpPoolIntent{}, phpPoolIntent{}
	m.fault = "disable-partial"
	if e := c.commit(context.Background()); e == nil {
		t.Fatal("failed disable committed")
	}
	if e := c.rollback(); e != nil {
		t.Fatal(e)
	}
	if m.states[m.old] != (phpPoolIntent{}) {
		t.Fatal("stopped pool started")
	}
}

func TestPHPBindingRestoresPublishedBindingAndStopsCandidate(t *testing.T) {
	c, m, before := bindingFixture(t, true)
	if e := c.commit(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.rollback(); e != nil {
		t.Fatal(e)
	}
	after, _ := os.ReadFile(c.path)
	if string(after) != string(before) || m.states[m.old] != (phpPoolIntent{true, true}) || m.states[m.target] != (phpPoolIntent{}) {
		t.Fatal(m.states, string(after))
	}
}

func TestPHPBindingRejectsExternalChangeBeforeCommandsAndDuringRollback(t *testing.T) {
	c, m, _ := bindingFixture(t, false)
	if e := os.WriteFile(c.path, []byte("external"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := c.commit(context.Background()); e == nil {
		t.Fatal("overwrote external binding")
	}
	if e := c.rollback(); e == nil {
		t.Fatal("rollback overwrote external binding")
	}
	actual, _ := os.ReadFile(c.path)
	if string(actual) != "external" || len(m.commands) != 0 {
		t.Fatal(string(actual), m.commands)
	}
}

func TestPHPBindingRejectsCorruptOriginalAndForeignPoolIdentity(t *testing.T) {
	for _, body := range []string{"broken", `{"id":"wrong","php_version_id":"php-8.4.25"}`} {
		t.Run(body, func(t *testing.T) {
			c, m, _ := bindingFixture(t, false)
			if e := os.WriteFile(c.path, []byte(body), 0600); e != nil {
				t.Fatal(e)
			}
			if _, e := c.s.newPHPBindingChange(context.Background(), c.site, c.path); e == nil {
				t.Fatal("invalid binding accepted")
			}
			if len(m.commands) != 0 {
				t.Fatal(m.commands)
			}
		})
	}
	c, m, _ := bindingFixture(t, false)
	if e := c.s.poolCommand(context.Background(), "stop", core.Site{ID: "../../foreign", PHPVersionID: "php-8.4.25"}); e == nil || len(m.commands) != 0 {
		t.Fatal(e, m.commands)
	}
}
