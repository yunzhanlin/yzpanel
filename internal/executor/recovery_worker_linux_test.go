//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRecoveryWorkerPrivateInputAndIndependentOwnership(t *testing.T) {
	want := RecoveryWorkerInput{Passphrase: "private\nfixture-passphrase", ProgressToken: strings.Repeat("a", 64), SnapshotSHA256: strings.Repeat("b", 64)}
	raw, _ := json.Marshal(want)
	got, e := ReadRecoveryWorkerInput(strings.NewReader(string(raw)))
	if e != nil || got != want {
		t.Fatal("private JSON input changed", e)
	}
	for _, raw := range []string{`{}`, string(raw) + `{}`, strings.Repeat("x", 4097), `{"passphrase":"private-fixture-password","progress_token":"` + want.ProgressToken + `","snapshot_sha256":"` + want.SnapshotSHA256 + `","command":"arbitrary"}`, strings.Replace(string(raw), `"passphrase":`, `"passphrase":"replaced","passphrase":`, 1), strings.Replace(string(raw), want.ProgressToken, "short", 1)} {
		if _, e = ReadRecoveryWorkerInput(strings.NewReader(raw)); e == nil {
			t.Fatal("unbounded or ambiguous input accepted")
		}
	}
	if e = requireRecoveryWorkerUnit(context.Background(), core.ID()); e == nil {
		t.Fatal("ordinary process admitted as independent recovery worker")
	}
	if lease, e := recoveryWorkerInstalledLease(); e == nil {
		lease.Close()
		t.Fatal("private test binary admitted as installed release")
	}
}

func TestRecoveryCoordinatorFourteenPhasesAndAbsentComponentBinding(t *testing.T) {
	s, source := coordinatorFixture(t)
	w, e := s.openRecoveryCoordinator(source.ImportID)
	if e != nil {
		t.Fatal(e)
	}
	defer w.close()
	names := []string{"quiesce", "mysql", "mariadb", "web", "waf-engine", "core", "authentication", "certificates", "backups", "waf-policy", "waf-history", "evidence", "access", "services"}
	var actions []recoveryCoordinatorAction
	applied := 0
	observed := []string{}
	w.observe = func(j recoveryCoordinatorJournal) error { observed = append(observed, j.State); return nil }
	for _, name := range names {
		actions = append(actions, recoveryCoordinatorAction{Name: name, NotApplicable: name == "mysql", Apply: func(context.Context) error { applied++; return nil }, Verify: func(context.Context) error { return nil }})
	}
	j, e := w.run(context.Background(), source, actions)
	if e != nil || j.State != "complete" || len(j.Phases) != 14 || !j.Phases[1].NotApplicable {
		t.Fatal("full ordered plan", e)
	}
	if applied != 14 || len(observed) != 29 {
		t.Fatal("durable phase projection coverage", applied, len(observed))
	}
	before, _ := os.ReadFile(filepath.Join(w.path, "journal.json"))
	observed = nil
	if _, e = w.run(context.Background(), source, actions); e != nil || applied != 14 || len(observed) != 0 {
		t.Fatal("completed replay reapplied or republished", e)
	}
	after, _ := os.ReadFile(filepath.Join(w.path, "journal.json"))
	if !reflect.DeepEqual(before, after) {
		t.Fatal("completed replay changed root journal")
	}
	actions[1].NotApplicable = false
	if _, e = w.run(context.Background(), source, actions); e == nil {
		t.Fatal("changed absent-component plan adopted")
	}
}

func TestRecoveryServiceIntentWorkerHandoffHooks(t *testing.T) {
	v, work, m := serviceIntentFixture(t)
	st := m.states["panel.service"]
	st.ActiveState = "inactive"
	st.SubState = "dead"
	m.states["panel.service"] = st
	before := []string{}
	calls := 0
	_, e := transactRecoveryServiceIntentWithHooks(context.Background(), v, work, m.run, recoveryServiceIntentHooks{before: func(want systemServiceState) error {
		before = append(before, want.Unit)
		if want.Unit == "panel.service" {
			return errors.New("owned progress port still occupied")
		}
		return nil
	}})
	if e == nil || m.states["panel.service"].ActiveState == "active" {
		t.Fatal("Core started before handoff")
	}
	hooks := recoveryServiceIntentHooks{before: func(want systemServiceState) error {
		calls++
		if want.Unit != "panel.service" {
			t.Fatal("completed services reentered handoff")
		}
		return nil
	}}
	if _, e = transactRecoveryServiceIntentWithHooks(context.Background(), v, work, m.run, hooks); e != nil {
		t.Fatal(e)
	}
	if calls != 1 || before[len(before)-1] != "panel.service" {
		t.Fatal("Core was not handed off last")
	}
	if _, e = transactRecoveryServiceIntentWithHooks(context.Background(), v, work, m.run, hooks); e != nil || calls != 1 {
		t.Fatal("completed replay repeated handoff", e)
	}
	v, work, m = serviceIntentFixture(t)
	for i, state := range v.manifest.ServiceState.Services {
		if state.Unit == "panel-executor.service" {
			state.ActiveState = "inactive"
			state.SubState = "dead"
			v.manifest.ServiceState.Services[i] = state
		}
	}
	if _, e = transactRecoveryServiceIntent(context.Background(), v, work, m.run, nil); e == nil {
		t.Fatal("ordinary executor permitted to stop itself")
	}
	if _, e = transactRecoveryServiceIntentWithHooks(context.Background(), v, work, m.run, recoveryServiceIntentHooks{independentWorker: true}); e != nil {
		t.Fatal("independent handoff rejected source executor stop", e)
	}
}
