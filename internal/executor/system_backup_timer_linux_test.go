//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestSystemBackupActiveTimerTriggerIsNotAnIntentChange(t *testing.T) {
	makeObservation := func(unit, substate string) systemServiceObservation {
		return systemServiceObservation{
			Capture: systemServiceCapture{Format: "panel-service-state-v1", Scope: systemServiceScope, Services: []systemServiceState{{
				systemServiceSpec: systemServiceSpec{Unit: unit, Kind: "foundation"},
				Present:           true, ActiveState: "active", SubState: substate, Startup: "enabled",
			}}},
			Identities: map[string]string{unit: "timer/100/0"},
		}
	}
	for _, test := range []struct {
		name, unit, firstSubstate, secondSubstate string
		change                                    func(*systemServiceObservation)
		wantStable                                bool
	}{
		{"timer fires", "panel-mysql-overwrite-recovery.timer", "waiting", "running", nil, true},
		{"timer returns to waiting", "panel-security-recovery.timer", "running", "waiting", nil, true},
		{"disabled timer", "panel-security-recovery.timer", "waiting", "running", func(o *systemServiceObservation) { o.Capture.Services[0].Startup = "disabled" }, false},
		{"stopped timer", "panel-security-recovery.timer", "waiting", "dead", func(o *systemServiceObservation) { o.Capture.Services[0].ActiveState = "inactive" }, false},
		{"restarted timer", "panel-security-recovery.timer", "waiting", "running", func(o *systemServiceObservation) { o.Identities[o.Capture.Services[0].Unit] = "timer/200/150" }, false},
		{"other timer substate", "panel-security-recovery.timer", "waiting", "elapsed", nil, false},
		{"service substate changes", "panel.service", "running", "exited", nil, false},
		{"replacement service process", "panel.service", "running", "running", func(o *systemServiceObservation) { o.Identities[o.Capture.Services[0].Unit] = "other-process/100/0" }, false},
		{"timer identity differs", "panel-security-recovery.timer", "waiting", "running", func(o *systemServiceObservation) { o.Capture.Services[0].ResourceID = "unexpected" }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			first := makeObservation(test.unit, test.firstSubstate)
			second := makeObservation(test.unit, test.secondSubstate)
			if test.change != nil {
				test.change(&second)
			}
			err := stableSystemServiceCapture(first, second)
			if (err == nil) != test.wantStable {
				t.Fatalf("stable=%v want=%v: %v", err == nil, test.wantStable, err)
			}
			if first.Capture.Services[0].SubState != test.firstSubstate || second.Capture.Services[0].SubState != test.secondSubstate {
				t.Fatal("comparison changed the actual captured service states")
			}
		})
	}
}

func TestRecoveryServiceIntentActiveTimerNeverRestartsForNormalTrigger(t *testing.T) {
	for _, sourceState := range []string{"waiting", "running"} {
		t.Run(sourceState, func(t *testing.T) {
			v, work, model := serviceIntentFixture(t)
			const timer = "panel-security-recovery.timer"
			for i, state := range v.manifest.ServiceState.Services {
				if state.Unit == timer {
					state.ActiveState, state.SubState, state.Startup = "active", sourceState, "enabled"
					v.manifest.ServiceState.Services[i] = state
				}
				model.states[state.Unit] = state
			}
			actual := model.states[timer]
			if sourceState == "waiting" {
				actual.SubState = "running"
			} else {
				actual.SubState = "waiting"
			}
			model.states[timer] = actual
			report, err := transactRecoveryServiceIntent(context.Background(), v, work, model.run, nil)
			if err != nil || !report.SourceServiceIntentApplied || report.Differences != 0 || len(model.commands) != 0 {
				t.Fatalf("normal timer activity changed recovery intent: differences=%d commands=%v err=%v", report.Differences, model.commands, err)
			}
			receipt := filepath.Join(work, "service-intent.json")
			before, _ := os.ReadFile(receipt)
			info, _ := os.Stat(receipt)
			actual.SubState = sourceState
			model.states[timer] = actual
			if _, err := transactRecoveryServiceIntent(context.Background(), v, work, model.run, nil); err != nil {
				t.Fatal("completed replay rejected a normal timer transition", err)
			}
			after, _ := os.ReadFile(receipt)
			current, _ := os.Stat(receipt)
			if string(before) != string(after) || !os.SameFile(info, current) || len(model.commands) != 0 {
				t.Fatal("completed replay rewrote receipt or restarted services")
			}
			actual.Startup = "disabled"
			model.states[timer] = actual
			if _, err := transactRecoveryServiceIntent(context.Background(), v, work, model.run, nil); err == nil {
				t.Fatal("completed replay ignored a real startup-policy change")
			}
			if len(model.commands) != 0 {
				t.Fatal("completed replay tried to undo operator changes")
			}
		})
	}
}

func TestSystemBackupActual606TimerObservationTrace(t *testing.T) {
	if os.Getenv("PANEL_M294_TIMER_TRACE") != "1" {
		t.Skip("requires the explicitly captured owned606 systemd observations")
	}
	raw, err := os.ReadFile("/var/lib/panel-m294-export-qa/service-observation-readonly.json")
	if err != nil {
		t.Fatal(err)
	}
	var trace struct {
		Units   []string                       `json:"units"`
		Records []map[string]map[string]string `json:"records"`
	}
	if err := json.Unmarshal(raw, &trace); err != nil || len(trace.Units) != 16 || len(trace.Records) != 12 {
		t.Fatal("invalid owned actual trace", err)
	}
	sort.Strings(trace.Units)
	specs := make([]systemServiceSpec, len(trace.Units))
	for i, unit := range trace.Units {
		specs[i] = systemServiceSpec{Unit: unit, Kind: "foundation"}
	}
	var previous systemServiceObservation
	transitions := 0
	for n, record := range trace.Records {
		observed, err := captureSystemServices(context.Background(), func(_ context.Context, name string, args ...string) (string, error) {
			if name != "/usr/bin/systemctl" {
				t.Fatal("unexpected command")
			}
			blocks := []string{}
			for _, unit := range trace.Units {
				values := record[unit]
				keys := []string{}
				for key := range values {
					keys = append(keys, key)
				}
				sort.Strings(keys)
				lines := []string{}
				for _, key := range keys {
					lines = append(lines, key+"="+values[key])
				}
				blocks = append(blocks, strings.Join(lines, "\n"))
			}
			return strings.Join(blocks, "\n\n"), nil
		}, specs)
		if err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			if err := stableSystemServiceCapture(previous, observed); err != nil {
				t.Fatalf("real stable source rejected between observations %d and %d: %v", n-1, n, err)
			}
			for i, state := range observed.Capture.Services {
				if state.SubState != previous.Capture.Services[i].SubState {
					transitions++
				}
			}
		}
		previous = observed
	}
	if transitions != 2 {
		t.Fatalf("expected both real timer transitions, saw %d", transitions)
	}
	t.Log("12 real606 observations, both normal timer transitions accepted; no service state rewritten")
}
