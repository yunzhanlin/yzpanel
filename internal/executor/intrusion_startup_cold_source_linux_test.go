//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"local/panel/internal/core"
)

// Constructed cold disk plus original legacy runtime, not a native migration.
func intrusionStartupColdSourceFixture(t *testing.T) (*Service, intrusionBackendGuard, []byte, intrusionBackendObservation, intrusionCurrentGateSpec) {
	t.Helper()
	s, g, _, current, spec := intrusionStartupGateFixture(t)
	g.Startup.Format = 4
	g.Startup.HandoffRoot = s.Config.SecurityDir
	g = intrusionStartupProtectedFixtureGuard(t, g)
	raw, err := intrusionBackendGuardEncode(g)
	if err != nil {
		t.Fatal(err)
	}
	spec.Control, spec.GuardSHA256 = g.Protection.Control, hardeningJournalDigest(raw)
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	cloned, _ := json.Marshal(current)
	if json.Unmarshal(cloned, &current) != nil {
		t.Fatal("clone")
	}
	current.FactoryFile = p.TargetFactoryFile
	current.Configuration.Entries = maps.Clone(current.Configuration.Entries)
	name := "jail.d/" + intrusionFactoryBaseName
	entry := current.Configuration.Entries[name]
	current.Configuration.Bytes += int64(len(p.TargetFactoryFile.Data)) - entry.Size
	// Pick an explicitly unused constructed identity; old+1 may already name
	// another real fixture file and must correctly fail the complete inventory.
	for _, other := range current.Configuration.Entries {
		if other.Inode >= entry.Inode {
			entry.Inode = other.Inode + 1
		}
	}
	entry.ModifiedNS++
	entry.ChangedNS++
	entry.Size, entry.SHA256 = int64(len(p.TargetFactoryFile.Data)), hardeningJournalDigest(p.TargetFactoryFile.Data)
	current.Configuration.Entries[name] = entry
	_, _, _, _, disk := intrusionPhaseLiveFixture(t, "persisted")
	current.EffectiveDump = bytes.Clone(disk.Dump)
	return s, g, raw, current, spec
}

func TestIntrusionStartupColdSourceJoinsOnlyOriginalLegacyAndTargetDisk(t *testing.T) {
	_, g, raw, current, spec := intrusionStartupColdSourceFixture(t)
	before, _ := json.Marshal(current)
	prepared := bytes.Clone(g.Preparation)
	if err := qualifyIntrusionStartupSourceStatic(g, current); err != nil {
		t.Fatal("cold target projection rejected", err)
	}
	module, _, _, err := renderIntrusionStartupGate(g, raw, current, spec)
	if err != nil || !bytes.Contains(module, []byte("_StartupStopLease(self._jail,channel,")) {
		t.Fatal("cold target gate did not bind original stop fence", err)
	}
	for _, kind := range []string{"old-disk", "replacement-pid", "runtime-recipe", "filter", "limits", "listener", "extra-config", "other-inode", "target-size", "target-hash", "dump", "old-format"} {
		t.Run(kind, func(t *testing.T) {
			var changed intrusionBackendObservation
			if json.Unmarshal(before, &changed) != nil {
				t.Fatal("clone")
			}
			guard := g
			switch kind {
			case "old-disk":
				p, _ := intrusionBackendPlanDecode(g.Preparation, g.ID)
				changed = p.Observation
			case "replacement-pid":
				changed.Legacy.PID = "5678"
			case "runtime-recipe":
				changed.Legacy.Recipe.Values["banEpoch"] = "1"
			case "filter":
				changed.JournalMatch = "_SYSTEMD_UNIT=other.service"
			case "limits":
				changed.MaxMatches++
			case "listener":
				changed.SSHPorts = []int{22}
			case "extra-config":
				changed.Configuration.Entries["jail.d/extra.conf"] = changed.Configuration.Entries["jail.d/"+intrusionFactoryBaseName]
			case "other-inode":
				for k, e := range changed.Configuration.Entries {
					if k != "jail.d/"+intrusionFactoryBaseName {
						e.Inode++
						changed.Configuration.Entries[k] = e
						break
					}
				}
			case "target-size", "target-hash":
				e := changed.Configuration.Entries["jail.d/"+intrusionFactoryBaseName]
				if kind == "target-size" {
					e.Size++
				} else {
					e.SHA256 = core.Hash("foreign")
				}
				changed.Configuration.Entries["jail.d/"+intrusionFactoryBaseName] = e
			case "dump":
				changed.EffectiveDump = append(changed.EffectiveDump, []byte("{}")...)
			case "old-format":
				copy := *g.Startup
				copy.Format = 3
				guard.Startup = &copy
			}
			if intrusionStartupSourceStaticEqual(guard, changed) {
				t.Fatal("unrelated change accepted", kind)
			}
		})
	}
	after, _ := json.Marshal(current)
	if !bytes.Equal(before, after) || !bytes.Equal(prepared, g.Preparation) {
		t.Fatal("comparison rewrote source or original preparation")
	}
}

func TestIntrusionStartupColdSourceRequiresOriginalPublishedCustody(t *testing.T) {
	s, lock, g, guard, _, _, _ := intrusionColdFactoryFixture(t)
	if err := s.persistIntrusionColdTargetFactoryAt(context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID), lock, g, guard); err != nil {
		t.Fatal(err)
	}
	p, _ := intrusionBackendPlanDecode(g.Preparation, g.ID)
	current := p.Observation
	current.Configuration, _ = s.readIntrusionConfigurationTree(context.Background())
	current.FactoryFile = p.TargetFactoryFile
	_, _, _, _, target := intrusionPhaseLiveFixture(t, "persisted")
	current.EffectiveDump = target.Dump
	before := intrusionUpgradeInventory(t, s.Config.StateDir)
	fingerprint, err := s.readIntrusionStartupColdSource(g, guard, &current)
	if err != nil || fingerprint == "" {
		t.Fatal(err)
	}
	if again, err := s.readIntrusionStartupColdSource(g, guard, nil); err != nil || again != fingerprint || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.StateDir)) {
		t.Fatal("readback changed original receipt", err)
	}
	name := "jail.d/" + intrusionFactoryBaseName
	entry := current.Configuration.Entries[name]
	entry.Inode++
	current.Configuration.Entries[name] = entry
	if _, err := s.readIntrusionStartupColdSource(g, guard, &current); err == nil {
		t.Fatal("stale observation of another inode accepted")
	}
	path := filepath.Join(s.Config.StateDir, intrusionFactoryTransitionDirectory, g.ID+"-"+g.Attempt, "forward.observed.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.readIntrusionStartupColdSource(g, guard, nil); err == nil {
		t.Fatal("unknown forward promoted to lease")
	}
}

func TestIntrusionStartupColdSourceCaptureKeepsActualTargetAndOriginalHistory(t *testing.T) {
	s, g, guard, current, spec := intrusionStartupColdSourceFixture(t)
	path := filepath.Join(s.Config.SecurityDir, intrusionStartupGateDirectory, intrusionBackendOperationName(g), spec.Control)
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	put := func(name string, value any) []byte {
		raw, err := intrusionBackendGuardEncode(value)
		if err != nil {
			t.Fatal(err)
		}
		if err = intrusionBackendExclusiveWrite(r, name, raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	module, binding, _, err := renderIntrusionStartupGate(g, guard, current, spec)
	if err != nil {
		t.Fatal(err)
	}
	name, _ := intrusionCurrentGateModuleName(spec.Control)
	intent := intrusionStartupGateIntent{3, g.ID, g.Attempt, spec.Control, hardeningJournalDigest(guard), spec, filepath.Join(path, name), core.Hash(string(module)), core.Hash(string(binding)), g.StartedAt}
	iraw := put("current.intent.json", intent)
	put("lease-spec.json", spec)
	for leaf, raw := range map[string][]byte{name: module, "binding.json": binding} {
		if err := intrusionBackendExclusiveWrite(r, leaf, raw); err != nil {
			t.Fatal(err)
		}
	}
	for _, phase := range []string{"stage", "begin"} {
		praw := put("current-"+phase+".intent.json", intrusionStartupPhaseIntent{1, spec.Control, core.Hash(string(iraw)), phase, g.StartedAt})
		result := intrusionCurrentGateAction
		if phase == "begin" {
			result = "started"
		}
		reply, _ := json.Marshal(map[string]any{"format": 3, "passed": true, "phase": phase, "result": result, "identity": intrusionCurrentIdentity(spec, intent.ModuleSHA256)})
		put("current-"+phase+".result.json", intrusionCurrentPhaseReply{3, spec.Control, core.Hash(string(iraw)), core.Hash(string(praw)), string(reply), g.StartedAt})
	}
	frame := intrusionCurrentFrame{Format: 1, ID: spec.ID, Attempt: spec.Attempt, Control: spec.Control, GuardSHA256: spec.GuardSHA256, ModuleSHA256: intent.ModuleSHA256, Phase: "checked", Deadline: spec.DeadlineBoottimeNS, NetNS: spec.NetNS, PID: spec.Manager.PID, Start: spec.Manager.Start, Rows: []intrusionCurrentTicket{}, Wire: current.Timing}
	if len(current.Timing.Bans) != 0 {
		t.Fatal("empty constructed source fixture changed")
	}
	static := intrusionCurrentStatic{1, spec.Manager.PID, spec.Manager.Start, spec.Version, []string{intrusionLegacyAction, intrusionCurrentGateAction}, intrusionCurrentIdentity(spec, intent.ModuleSHA256), spec.Legacy, map[string]int{"maxretry": current.Settings["max_retry"], "findtime": current.Settings["find_time_minutes"] * 60, "bantime": current.Settings["ban_time_minutes"] * 60, "maxmatches": current.MaxMatches}, current.JournalMatch, current.FilterMetadata}
	capture := intrusionStartupCapture{1, hardeningJournalDigest(guard), intent.ModuleSHA256, frame, current, static, g.StartedAt}
	put("snapshot.json", capture)
	before := intrusionUpgradeInventory(t, s.Config.SecurityDir)
	if err = s.validateIntrusionStartupCaptureRecords(r, g, guard); err != nil {
		t.Fatal(err)
	}
	model, err := planIntrusionStartupProtection(g, guard, capture.Current, spec, intent.ModuleSHA256, frame)
	if err != nil || validateIntrusionStartupProtectionModel(model) != nil || !reflect.DeepEqual(model.Current, current) || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SecurityDir)) {
		t.Fatal("raw target capture/model changed or invalid", err)
	}
	p, _ := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if reflect.DeepEqual(model.Current.Configuration, p.Observation.Configuration) || !reflect.DeepEqual(model.Current.FactoryFile, p.TargetFactoryFile) {
		t.Fatal("target source disguised as original disk")
	}
	capture.Current = p.Observation
	wrong, _ := intrusionBackendGuardEncode(capture)
	if err = r.WriteFile("snapshot.json", wrong, 0600); err != nil {
		t.Fatal(err)
	}
	if err = s.validateIntrusionStartupCaptureRecords(r, g, guard); err == nil {
		t.Fatal("format4 history accepted a fabricated old disk capture")
	}
}

func TestIntrusionFactoryEvidenceReportsRefusalWithoutFreshRead(t *testing.T) {
	p := intrusionRejoinPin{Label: "original-stage", Exists: true, Device: 1, Inode: 2, Mode: 0644, UID: 0, GID: 0, Size: 3, Modified: 4, Changed: 5, SHA256: core.Hash("abc")}
	for _, kind := range []string{"inode", "ctime-regression", "mtime", "read-failed"} {
		t.Run(kind, func(t *testing.T) {
			actual := p
			var cause error
			switch kind {
			case "inode":
				actual.Inode++
			case "ctime-regression":
				actual.Changed--
			case "mtime":
				actual.Modified++
			case "read-failed":
				cause = errors.New("constructed original read failure")
			}
			err := intrusionFactoryPinRefusal("forward-publish", "refused", p, actual, cause)
			var evidence *intrusionFactoryEvidenceError
			if !errors.As(err, &evidence) || evidence.Reason != kind || *evidence.Expected != p || *evidence.Actual != actual || !strings.Contains(err.Error(), kind) || cause != nil && !errors.Is(err, cause) {
				t.Fatal(err)
			}
			if cause == nil && intrusionFactoryRenamedStage(p, actual) {
				t.Fatal("diagnostics relaxed original custody comparison")
			}
		})
	}
	err := intrusionFactoryTimeRefusal("forward-intent", "refused", "2026-11-20T00:00:01Z", "2026-11-20T00:00:00Z")
	var evidence *intrusionFactoryEvidenceError
	if !errors.As(err, &evidence) || evidence.PreviousAt <= evidence.ActualAt {
		t.Fatal(err)
	}
}
