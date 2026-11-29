//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type serviceIntentModel struct {
	states   map[string]systemServiceState
	commands []string
}

func (m *serviceIntentModel) run(_ context.Context, bin string, args ...string) (string, error) {
	if bin != "/usr/bin/systemctl" || len(args) == 0 {
		return "", errors.New("unexpected service command")
	}
	sep := -1
	runtime := false
	for i, a := range args {
		if a == "--" {
			sep = i
		}
		if a == "--runtime" {
			runtime = true
		}
	}
	if sep < 0 {
		return "", errors.New("missing explicit unit delimiter")
	}
	if args[0] == "show" {
		out := []string{}
		for _, unit := range args[sep+1:] {
			s, ok := m.states[unit]
			if !ok {
				return "", errors.New("unknown unit")
			}
			load := "loaded"
			if !s.Present {
				load = "not-found"
			}
			if strings.HasPrefix(s.Startup, "masked") {
				load = "masked"
			}
			pid := "MainPID=0\n"
			if strings.HasSuffix(unit, ".timer") {
				pid = ""
			}
			out = append(out, fmt.Sprintf("Id=%s\nLoadState=%s\nActiveState=%s\nSubState=%s\nUnitFileState=%s\n%sActiveEnterTimestampMonotonic=1\nInactiveEnterTimestampMonotonic=2", unit, load, s.ActiveState, s.SubState, s.Startup, pid))
		}
		return strings.Join(out, "\n\n") + "\n", nil
	}
	if len(args) != sep+2 {
		return "", errors.New("unexpected action scope")
	}
	unit := args[sep+1]
	s := m.states[unit]
	m.commands = append(m.commands, strings.Join(args, " "))
	switch args[0] {
	case "enable":
		s.Startup = "enabled"
		if runtime {
			s.Startup = "enabled-runtime"
		}
	case "disable":
		s.Startup = "disabled"
	case "mask":
		s.Startup = "masked"
		if runtime {
			s.Startup = "masked-runtime"
		}
	case "unmask":
		s.Startup = "disabled"
	case "start":
		s.ActiveState = "active"
		s.SubState = "running"
		if strings.HasSuffix(unit, ".timer") {
			s.SubState = "waiting"
		}
	case "stop":
		s.ActiveState = "inactive"
		s.SubState = "dead"
	default:
		return "", errors.New("unknown action")
	}
	m.states[unit] = s
	return "", nil
}

func serviceIntentFixture(t *testing.T) (verifiedSystemBundle, string, *serviceIntentModel) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root service intent journal")
	}
	files := serviceTestFiles()
	o := serviceTestObservation(t, files)
	v := verifiedSystemBundle{digest: strings.Repeat("a", 64), files: files, manifest: systemBackupManifest{ServiceState: &o.Capture}}
	m := &serviceIntentModel{states: map[string]systemServiceState{}}
	for _, s := range o.Capture.Services {
		m.states[s.Unit] = s
	}
	// Startup and running are deliberately independent source intentions.
	for i, s := range v.manifest.ServiceState.Services {
		switch s.Unit {
		case "nginx.service":
			s.Startup = "disabled"
			s.ActiveState = "active"
			s.SubState = "running"
		case "panel.service":
			s.Startup = "enabled"
			s.ActiveState = "active"
			s.SubState = "running"
		case "panel-executor.service":
			s.Startup = "enabled"
			s.ActiveState = "active"
			s.SubState = "running"
			m.states[s.Unit] = s
		case "panel-gateway.service":
			s.Startup = "enabled"
		}
		v.manifest.ServiceState.Services[i] = s
	}
	return v, privateFixtureDir(t), m
}

func TestRecoveryServiceIntentResumeAndIndependentStartup(t *testing.T) {
	v, work, m := serviceIntentFixture(t)
	cut := true
	step := func(unit string) error {
		if unit == "nginx.service" && cut {
			return errors.New("owned cut after service change before receipt")
		}
		return nil
	}
	if _, err := transactRecoveryServiceIntent(context.Background(), v, work, m.run, step); err == nil {
		t.Fatal("cut absent")
	}
	if s := m.states["nginx.service"]; s.Startup != "disabled" || s.ActiveState != "active" {
		t.Fatal(s)
	}
	cut = false
	r, err := transactRecoveryServiceIntent(context.Background(), v, work, m.run, step)
	if err != nil || !r.SourceServiceIntentApplied || r.Differences != 0 || r.WholeMachineRestored {
		t.Fatal(r, err)
	}
	for _, cmd := range m.commands {
		if strings.Contains(cmd, "--now") {
			t.Fatal("running conflated with startup")
		}
	}
	last := m.commands[len(m.commands)-1]
	if last != "start -- panel.service" {
		t.Fatal("Core not started last", m.commands)
	}
	n := len(m.commands)
	p := filepath.Join(work, "service-intent.json")
	before, _ := os.ReadFile(p)
	st, _ := os.Stat(p)
	if _, err = transactRecoveryServiceIntent(context.Background(), v, work, m.run, nil); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(p)
	next, _ := os.Stat(p)
	if string(before) != string(after) || !os.SameFile(st, next) || len(m.commands) != n {
		t.Fatal("complete replay mutated receipt or services")
	}
}

func TestRecoveryServiceIntentRefusesChangedCompletedState(t *testing.T) {
	v, work, m := serviceIntentFixture(t)
	if _, err := transactRecoveryServiceIntent(context.Background(), v, work, m.run, nil); err != nil {
		t.Fatal(err)
	}
	s := m.states["nginx.service"]
	s.ActiveState = "inactive"
	s.SubState = "dead"
	m.states[s.Unit] = s
	n := len(m.commands)
	if _, err := transactRecoveryServiceIntent(context.Background(), v, work, m.run, nil); err == nil {
		t.Fatal("external service change was overwritten")
	}
	if len(m.commands) != n {
		t.Fatal("completed service restarted on replay")
	}
}

func TestRecoveryServiceIntentPreflightRejectsBeforeAnyChange(t *testing.T) {
	for _, kind := range []string{"presence", "source-failed", "executor-stop", "static-startup", "transition"} {
		t.Run(kind, func(t *testing.T) {
			v, work, m := serviceIntentFixture(t)
			for i, s := range v.manifest.ServiceState.Services {
				if kind == "source-failed" && s.Unit == "panel.service" {
					s.ActiveState = "failed"
					s.SubState = "failed"
					v.manifest.ServiceState.Services[i] = s
				}
				if kind == "executor-stop" && s.Unit == "panel-executor.service" {
					s.ActiveState = "inactive"
					s.SubState = "dead"
					v.manifest.ServiceState.Services[i] = s
				}
				if kind == "static-startup" && s.Unit == "panel.service" {
					s.Startup = "static"
					v.manifest.ServiceState.Services[i] = s
				}
			}
			s := m.states["panel.service"]
			if kind == "presence" {
				s.Present = false
				s.Startup = ""
			}
			if kind == "transition" {
				s.ActiveState = "activating"
				s.SubState = "start"
			}
			m.states[s.Unit] = s
			if _, err := transactRecoveryServiceIntent(context.Background(), v, work, m.run, nil); err == nil {
				t.Fatal("unsafe service plan accepted")
			}
			if len(m.commands) != 0 {
				t.Fatal("preflight already changed services", m.commands)
			}
		})
	}
}

func TestRecoveryServiceIntentMaskedRuntimeAndStoppedEnabled(t *testing.T) {
	m := &serviceIntentModel{states: map[string]systemServiceState{}}
	want := systemServiceState{systemServiceSpec: systemServiceSpec{Unit: "owned-test.service", Kind: "foundation"}, Present: true, ActiveState: "inactive", SubState: "dead", Startup: "enabled"}
	actual := want
	actual.Startup = "masked-runtime"
	m.states[want.Unit] = actual
	if err := reconcileRecoveryService(context.Background(), want, m.run); err != nil {
		t.Fatal(err)
	}
	if m.states[want.Unit] != want {
		t.Fatal(m.states[want.Unit])
	}
	for _, cmd := range m.commands {
		if strings.HasPrefix(cmd, "start ") {
			t.Fatal("enabled stopped source was started")
		}
	}
}

func TestRecoveryServiceIntentRetainsMatchingFailedObservation(t *testing.T) {
	v, work, m := serviceIntentFixture(t)
	for i, s := range v.manifest.ServiceState.Services {
		if s.Unit == "panel.service" {
			s.ActiveState = "failed"
			s.SubState = "failed"
			v.manifest.ServiceState.Services[i] = s
			m.states[s.Unit] = s
		}
	}
	r, err := transactRecoveryServiceIntent(context.Background(), v, work, m.run, nil)
	if err != nil || r.Differences != 0 || !r.SourceServiceIntentApplied {
		t.Fatal(r, err)
	}
	if m.states["panel.service"].ActiveState != "failed" {
		t.Fatal("failed source observation was converted to running")
	}
	for _, command := range m.commands {
		if strings.HasSuffix(command, "-- panel.service") {
			t.Fatal("already matching failed unit was restarted", command)
		}
	}
}
