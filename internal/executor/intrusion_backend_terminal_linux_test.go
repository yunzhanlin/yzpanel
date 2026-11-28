//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func intrusionBackendTerminalFixture(t *testing.T) (*Service, intrusionBackendTerminal, []byte) {
	t.Helper()
	g, guard, cp := intrusionCurrentCheckpointV2Fixture(t)
	encode := func(v any) []byte {
		raw, err := intrusionBackendGuardEncode(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	craw := encode(cp)
	d := intrusionRejoinDispatch{1, g.ID, g.Attempt, cp.ControlID, hardeningJournalDigest(craw), cp.Operation, cp.Generation, cp.At}
	draw := encode(d)
	r := intrusionRejoinResult{1, g.ID, g.Attempt, cp.ControlID, d.CheckpointSHA256, hardeningJournalDigest(draw), "current_legacy_unique_pending_original_recovery", cp.Generation + 1, cp.Manager, true, cp.OriginalResultState, cp.OriginalResultSHA256, cp.Model.RulesetSHA256, cp.At}
	rraw := encode(r)
	controls := append([]intrusionRejoinPin{}, cp.PriorPins...)
	prefix := "prior/" + cp.ControlID + "/"
	controls = append(controls, intrusionRejoinPin{Label: prefix, Exists: true, Device: 1, Inode: 1, Mode: uint32(os.ModeDir | 0700)})
	for leaf, raw := range map[string][]byte{"checkpoint.json": craw, "dispatch.json": draw, "result.json": rraw} {
		controls = append(controls, intrusionRejoinPin{Label: prefix + leaf, Exists: true, Device: 1, Inode: 2, Mode: 0600, Size: int64(len(raw)), SHA256: hardeningJournalDigest(raw)})
	}
	for _, record := range cp.CurrentGate.Records {
		pin := record.Pin
		pin.Label = prefix + record.Leaf
		controls = append(controls, pin)
	}
	slices.SortFunc(controls, func(a, b intrusionRejoinPin) int { return strings.Compare(a.Label, b.Label) })
	v := intrusionBackendTerminal{1, "previous_backend_recovered", g.ID, g.Attempt, hardeningJournalDigest(guard), guard, cp.ControlID, craw, draw, rraw, cp.Current, cp.Manager, intrusionRejoinImage{cp.Model.ProjectedIPv4, cp.Model.ProjectedIPv6, cp.Model.ProjectedNft, cp.Image.Tables}, r.Generation, cp.OriginalPins, controls, cp.CurrentGate.SourcePins, cp.At}
	raw := encode(v)
	if _, err := intrusionBackendTerminalDecode(raw, v.ID); err != nil {
		t.Fatal("complete fixture", err)
	}
	var intent intrusionCurrentControlIntent
	if json.Unmarshal(cp.CurrentGate.Records[0].Raw, &intent) != nil {
		t.Fatal("fixture private root")
	}
	s := New(Config{SecurityDir: intent.Spec.SecurityDir, SystemRoot: filepath.Dir(filepath.Dir(intent.Spec.SecurityDir))})
	return s, v, raw
}

func TestIntrusionBackendTerminalClosedBindingsAndUnknownHistory(t *testing.T) {
	_, original, raw := intrusionBackendTerminalFixture(t)
	for _, kind := range []string{"migration-success", "missing-guard", "guard-sha", "other-attempt", "same-job", "partial-checkpoint", "missing-dispatch", "partial-result", "result-unknown", "result-old-state-promoted", "result-generation", "checkpoint-format1", "missing-control", "changed-control-inode", "changed-original", "missing-module", "changed-module-inode", "duplicate-pin", "manager", "current-retimed", "projected-not-actual", "foreign-nat", "time", "extra-field", "noncanonical"} {
		t.Run(kind, func(t *testing.T) {
			var v intrusionBackendTerminal
			if json.Unmarshal(raw, &v) != nil {
				t.Fatal("clone")
			}
			switch kind {
			case "migration-success":
				v.State = "committed"
			case "missing-guard":
				v.Guard = nil
			case "guard-sha":
				v.GuardSHA256 = core.Hash("foreign")
			case "other-attempt":
				v.Attempt = core.ID()
			case "same-job":
				v.RecoveryJobID = v.ID
			case "partial-checkpoint":
				v.Checkpoint = v.Checkpoint[:20]
			case "missing-dispatch":
				v.Dispatch = nil
			case "partial-result":
				v.Result = nil
			case "result-unknown", "result-old-state-promoted", "result-generation":
				var r intrusionRejoinResult
				_ = json.Unmarshal(v.Result, &r)
				if kind == "result-unknown" {
					r.State = "dispatch_unknown"
				}
				if kind == "result-old-state-promoted" {
					r.OriginalResultState = "confirmed"
				}
				if kind == "result-generation" {
					r.Generation++
				}
				v.Result, _ = intrusionBackendGuardEncode(r)
			case "checkpoint-format1":
				var cp intrusionRejoinCheckpoint
				_ = json.Unmarshal(v.Checkpoint, &cp)
				cp.Format = 1
				v.Checkpoint, _ = intrusionBackendGuardEncode(cp)
			case "missing-control":
				v.ControlPins = v.ControlPins[:len(v.ControlPins)-1]
			case "changed-control-inode":
				for i := range v.ControlPins {
					if strings.HasSuffix(v.ControlPins[i].Label, "current.intent.json") {
						v.ControlPins[i].Inode++
					}
				}
			case "changed-original":
				v.OriginalPins[0].Inode++
			case "missing-module":
				v.ModulePins = v.ModulePins[:len(v.ModulePins)-1]
			case "changed-module-inode":
				v.ModulePins[0].Inode++
			case "duplicate-pin":
				v.ControlPins = append(v.ControlPins, v.ControlPins[0])
			case "manager":
				v.Manager.InvocationID = core.ID()
			case "current-retimed":
				v.Current.Legacy.ProcessStart = "9999"
			case "projected-not-actual":
				var cp intrusionRejoinCheckpoint
				_ = json.Unmarshal(v.Checkpoint, &cp)
				v.Image = cp.Image
			case "foreign-nat":
				v.Image.Save4 = append(v.Image.Save4, []byte("*nat\n:FOREIGN ACCEPT [0:0]\nCOMMIT\n")...)
			case "time":
				v.FinishedAt = "2000-01-01T00:00:00Z"
			}
			body, _ := intrusionBackendGuardEncode(v)
			if kind == "extra-field" {
				body = bytes.Replace(body, []byte(`"format": 1,`), []byte(`"format": 1, "source": "other",`), 1)
			}
			if kind == "noncanonical" {
				body = append(body, '\n')
			}
			if _, err := intrusionBackendTerminalDecode(body, original.ID); err == nil {
				t.Fatal("accepted an unclosed or substituted recovery", kind)
			}
		})
	}
}

func TestIntrusionBackendTerminalExclusiveArchiveAndReadonlyRetry(t *testing.T) {
	s, v, raw := intrusionBackendTerminalFixture(t)
	// The historical reader must never need the original process or native IO.
	s.Config.Run = func(context.Context, string, ...string) (string, error) { t.Fatal("historical Run"); return "", nil }
	s.Config.Inspect = s.Config.Run
	if _, _, err := s.intrusionBackendTerminalRead(v.ID); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := s.intrusionBackendTerminalPublish(v); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Config.SecurityDir, intrusionBackendTerminals, v.ID+".json")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		read, stored, err := s.intrusionBackendTerminalRead(v.ID)
		if err != nil || read.RecoveryJobID != v.RecoveryJobID || !bytes.Equal(stored, raw) {
			t.Fatal("historical read", err)
		}
	}
	if err := s.intrusionBackendTerminalPublish(v); err == nil {
		t.Fatal("overwrote immutable recovery")
	}
	after, err := os.Stat(path)
	if err != nil || !intrusionCleanupRecordSame(before, after) {
		t.Fatal("original terminal metadata changed", err)
	}
	root, err := s.intrusionBackendTerminalRoot(false)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err = intrusionBackendExclusiveWrite(root, ".backend-terminal-"+core.ID()+".tmp", nil); err != nil {
		t.Fatal(err)
	}
	if err = intrusionBackendTerminalBudget(root, 0); err != nil {
		t.Fatal("empty stage retained", err)
	}
	// A synthetic post-close fixture, not a claim of live native recovery.
	if err = os.Remove(filepath.Join(s.Config.SecurityDir, intrusionPendingName)); err != nil {
		t.Fatal(err)
	}
	steps := []string{}
	for i := 0; i < 2; i++ {
		handled, err := s.recoverIntrusionBackendOperation(context.Background(), nil, v.ID, v.GuardSHA256, core.ID(), func(x string) { steps = append(steps, x) })
		if err != nil || !handled {
			t.Fatal("closed archive retry", handled, err)
		}
	}
	if len(steps) != 2 {
		t.Fatal("missing historical recovery result")
	}
	// The read-only workspace must still show this terminal while the separate
	// historical mutation latch remains closed. No command may run successfully.
	s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
		return "", errors.New("current state deliberately unknown")
	}
	workspace, err := s.inspectIntrusionWorkspace(context.Background())
	if err != nil || workspace.StateKnown || workspace.Current != nil || workspace.Pending != nil || len(workspace.History) != 1 || workspace.History[0].ID != v.ID || workspace.History[0].State != "previous_backend_recovered" {
		t.Fatal("closed backend workspace", workspace, err)
	}
	if _, err = s.intrusionJournalInventoryRead(); err == nil {
		t.Fatal("readonly history opened mutation admission")
	}
	if handled, err := s.recoverIntrusionBackendOperation(context.Background(), nil, v.ID, core.Hash("foreign guard"), core.ID(), func(string) { t.Fatal("false success") }); !handled || err == nil {
		t.Fatal("substituted guard accepted")
	}
	if err = root.Symlink("/etc/passwd", core.ID()+".json"); err != nil {
		t.Fatal(err)
	}
	if err = intrusionBackendTerminalBudget(root, 0); err == nil {
		t.Fatal("archive followed unsafe link")
	}
}

func TestIntrusionBackendWorkspaceShowsPendingWithoutMutationOrHealthyClaim(t *testing.T) {
	s, lock, g, guard, _ := intrusionRejoinCheckpointFixture(t)
	lock.Close()
	s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
		return "", errors.New("fixture current runtime not observed")
	}
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("readonly workspace Run")
		return "", nil
	}
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	out, err := s.inspectIntrusionWorkspace(context.Background())
	if err != nil || out.StateKnown || out.Current != nil || out.Pending == nil || out.Pending.ID != g.ID || out.Pending.SHA256 != hardeningJournalDigest(guard) || out.Pending.Action != "backend-migration" || out.Pending.RecoveryPermitted {
		t.Fatal("backend pending hidden/promoted", out, err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("readonly backend workspace wrote state")
	}
	encoded, _ := json.Marshal(out)
	if bytes.Contains(encoded, []byte(`"kernel"`)) || bytes.Contains(encoded, []byte(`"checkpoint"`)) || bytes.Contains(encoded, []byte(`"recipe"`)) || len(encoded) > 4096 {
		t.Fatal("workspace disclosed raw private record")
	}
}

func TestIntrusionBackendWorkspaceProtectedStartupRetainsIncompleteRecovery(t *testing.T) {
	for _, scenario := range []string{"no-permanent-definition", "no-original-observer", "foreign-dispatch", "partial-arm"} {
		t.Run(scenario, func(t *testing.T) {
			c, s, g, guard := intrusionStartupFilesFixtureWithFormat(t, true, 3)
			operation, _, err := s.intrusionBackendOperationRoot(g, true)
			if err != nil {
				t.Fatal(err)
			}
			defer operation.Close()
			if err = intrusionBackendExclusiveWrite(operation, "guard.json", guard); err != nil {
				t.Fatal(err)
			}
			if scenario != "no-permanent-definition" {
				definition, _, err := intrusionBackendOpenPrivate(c.root, intrusionStartupDefinitionDirectory, true)
				if err != nil {
					t.Fatal(err)
				}
				defer definition.Close()
				if err = intrusionBackendExclusiveWrite(definition, intrusionStartupSteadyLoadObservedLeaf, []byte("{}\n")); err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "foreign-dispatch":
				if err = intrusionBackendExclusiveWrite(operation, intrusionBackendIntentName(0), []byte("{}\n")); err != nil {
					t.Fatal(err)
				}
			case "partial-arm":
				observer, _, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, true)
				if err != nil {
					t.Fatal(err)
				}
				defer observer.Close()
				if err = intrusionBackendExclusiveWrite(observer, "arm.json", []byte("{")); err != nil {
					t.Fatal(err)
				}
			}
			prohibit := func(context.Context, string, ...string) (string, error) {
				t.Fatal("incomplete startup record reached current native commands")
				return "", nil
			}
			s.Config.Inspect, s.Config.Run = prohibit, prohibit
			c.lock.Close()
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			for i := 0; i < 2; i++ {
				out, err := s.inspectIntrusionWorkspace(context.Background())
				if err != nil || out.Pending == nil || out.Pending.ID != g.ID ||
					out.Pending.SHA256 != hardeningJournalDigest(guard) || out.Pending.RecoveryPermitted ||
					out.StateKnown || out.Current != nil {
					t.Fatal("incomplete startup was hidden or admitted", out, err)
				}
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("startup preflight altered the filesystem")
			}
		})
	}
}
