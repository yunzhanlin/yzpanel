//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func intrusionCurrentCheckpointV2Fixture(t *testing.T) (intrusionBackendGuard, []byte, intrusionRejoinCheckpoint) {
	t.Helper()
	s, lock, g, raw, cp := intrusionRejoinCheckpointFixture(t)
	defer lock.Close() // This helper returns immutable evidence, not write authority.
	p, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if e != nil {
		t.Fatal(e)
	}
	spec := intrusionCurrentGateSpec{Format: 2, ID: g.ID, Attempt: g.Attempt, Control: cp.ControlID, GuardSHA256: hardeningJournalDigest(raw), Boot: p.BootID, SecurityDir: s.Config.SecurityDir, Manager: cp.Manager, Version: cp.Current.Legacy.Version, Legacy: cp.Current.Legacy.Recipe, WorkerPID: "3456", WorkerStart: "1234567", Worker: intrusionBackendProgram{Path: "/usr/bin/panel-executor", SHA256: core.Hash("private compiled worker")}, NetNS: cp.NetNS, IssuedBoottimeNS: 1, DeadlineBoottimeNS: 1 + intrusionCurrentGateLifetimeNS}
	module, binding, e := renderIntrusionCurrentGate(g, raw, cp.Current, spec)
	if e != nil {
		t.Fatal(e)
	}
	name, _ := intrusionCurrentGateModuleName(cp.ControlID)
	intent := intrusionCurrentControlIntent{2, g.ID, g.Attempt, cp.ControlID, spec.GuardSHA256, spec, filepath.Join(spec.SecurityDir, intrusionCurrentGateDirectory, intrusionBackendOperationName(g), cp.ControlID, name), core.Hash(string(module)), core.Hash(string(binding)), cp.OriginalPins, cp.PriorPins, []intrusionRejoinPin{}, cp.At}
	pin := func(label string, raw []byte, dir bool) intrusionRejoinPin {
		p := intrusionRejoinPin{Label: label, Exists: true, Device: 1, Inode: 2, Mode: 0600, Size: int64(len(raw)), Modified: 1, Changed: 1, SHA256: core.Hash(string(raw))}
		if dir {
			p.Mode = uint32(os.ModeDir | 0700)
			p.SHA256 = ""
		}
		return p
	}
	proof := intrusionRejoinGateProof{Format: 1, Records: []intrusionCurrentRecordProof{}, SourcePins: []intrusionRejoinPin{}, ReadyAt: 1, CheckedAt: 2}
	encode := func(v any) []byte {
		raw, e := intrusionBackendGuardEncode(v)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	ir := encode(intent)
	proof.Records = append(proof.Records, intrusionCurrentRecordProof{"current.intent.json", ir, pin("current.intent.json", ir, false)})
	for _, phase := range []string{"stage", "begin"} {
		pi := encode(struct {
			Format       int    `json:"format"`
			Control      string `json:"control"`
			IntentSHA256 string `json:"intent_sha256"`
			Phase        string `json:"phase"`
			At           string `json:"at"`
		}{1, cp.ControlID, core.Hash(string(ir)), phase, cp.At})
		leaf := "current-" + phase + ".intent.json"
		proof.Records = append(proof.Records, intrusionCurrentRecordProof{leaf, pi, pin(leaf, pi, false)})
		result := "panel-current-lease"
		if phase == "begin" {
			result = "started"
		}
		reply, _ := json.Marshal(map[string]any{"format": 2, "passed": true, "phase": phase, "result": result, "identity": intrusionCurrentIdentity(spec, intent.ModuleSHA256)})
		pr := encode(intrusionCurrentPhaseReply{1, cp.ControlID, core.Hash(string(ir)), core.Hash(string(pi)), string(reply), cp.At})
		leaf = "current-" + phase + ".result.json"
		proof.Records = append(proof.Records, intrusionCurrentRecordProof{leaf, pr, pin(leaf, pr, false)})
	}
	prefix := "current/" + cp.ControlID + "/"
	specRaw := encode(spec)
	for _, f := range []struct {
		name string
		raw  []byte
		dir  bool
	}{{"", nil, true}, {"lease-spec.json", specRaw, false}, {name, module, false}, {"binding.json", binding, false}, {"__pycache__/", nil, true}, {"__pycache__/" + strings.TrimSuffix(name, ".py") + ".cpython-311.pyc", []byte("opaque-private-cache"), false}} {
		proof.SourcePins = append(proof.SourcePins, pin(prefix+f.name, f.raw, f.dir))
	}
	slices.SortFunc(proof.SourcePins, func(a, b intrusionRejoinPin) int { return strings.Compare(a.Label, b.Label) })
	frame := intrusionCurrentFrame{Format: 1, ID: g.ID, Attempt: g.Attempt, Control: cp.ControlID, GuardSHA256: spec.GuardSHA256, ModuleSHA256: intent.ModuleSHA256, Phase: "ready", Deadline: spec.DeadlineBoottimeNS, NetNS: spec.NetNS, PID: cp.Manager.PID, Start: cp.Manager.Start, Rows: []intrusionCurrentTicket{}, Wire: cp.Current.Timing}
	bans, e := intrusionLiveBansDecode(encode(cp.Current.Timing), cp.Manager.PID, cp.Manager.Start)
	if e != nil {
		t.Fatal(e)
	}
	for i, b := range bans {
		frame.Rows = append(frame.Rows, intrusionCurrentTicket{IP: b.Address.String(), Object: uint64(i + 1), Start: 1700000000, Duration: b.Duration, End: 1700000000 + float64(b.Duration), Banned: true, BanCount: 1})
	}
	proof.Ready = frame
	frame.Phase = "checked"
	proof.Checked = frame
	cp.Format = 2
	cp.CurrentGate = &proof
	return g, raw, cp
}

func TestIntrusionCurrentCheckpointV2ClosedEvidenceAndHistoricalReads(t *testing.T) {
	g, guard, cp := intrusionCurrentCheckpointV2Fixture(t)
	raw, e := intrusionBackendGuardEncode(cp)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = intrusionRejoinCheckpointDecode(raw, g, guard, cp.ControlID); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"missing-gate", "missing-record", "record-sha", "record-inode", "intent-control", "source-missing", "source-hash", "source-mode", "foreign-source", "ready-object", "ready-unbanned", "current-wire", "checked-time", "module", "epoch", "orphans-on-duplicate", "operation", "format1-with-proof"} {
		t.Run(kind, func(t *testing.T) {
			var v intrusionRejoinCheckpoint
			if json.Unmarshal(raw, &v) != nil {
				t.Fatal("clone")
			}
			switch kind {
			case "missing-gate":
				v.CurrentGate = nil
			case "missing-record":
				v.CurrentGate.Records = v.CurrentGate.Records[:4]
			case "record-sha":
				v.CurrentGate.Records[0].Pin.SHA256 = core.Hash("foreign")
			case "record-inode":
				v.CurrentGate.Records[0].Pin.Inode = 0
			case "intent-control":
				v.CurrentGate.Records[0].Raw = bytes.Replace(v.CurrentGate.Records[0].Raw, []byte(cp.ControlID), []byte(core.ID()), 1)
			case "source-missing":
				v.CurrentGate.SourcePins = v.CurrentGate.SourcePins[:5]
			case "source-hash":
				for i := range v.CurrentGate.SourcePins {
					if strings.HasSuffix(v.CurrentGate.SourcePins[i].Label, "binding.json") {
						v.CurrentGate.SourcePins[i].SHA256 = core.Hash("different")
					}
				}
			case "source-mode":
				v.CurrentGate.SourcePins[0].Mode = 0777
			case "foreign-source":
				v.CurrentGate.SourcePins[0].Label = "unknown"
			case "ready-object":
				v.CurrentGate.Checked.Rows[0].Object++
			case "ready-unbanned":
				v.CurrentGate.Ready.Rows[0].Banned = false
			case "current-wire":
				v.CurrentGate.Checked.Wire.Bans = []string{}
			case "checked-time":
				v.CurrentGate.CheckedAt = 0
			case "module":
				v.CurrentGate.Ready.ModuleSHA256 = core.Hash("foreign")
			case "epoch":
				v.CurrentGate.Checked.Rows[0].Epoch++
			case "orphans-on-duplicate":
				v.OriginalOrphans = &intrusionLegacyOrphanPlan{Format: 1}
			case "operation":
				v.Operation = "retire-exact-original-and-current-duplicates"
			case "format1-with-proof":
				v.Format = 1
			}
			b, _ := intrusionBackendGuardEncode(v)
			if _, e = intrusionRejoinCheckpointDecode(b, g, guard, cp.ControlID); e == nil {
				t.Fatal("unbound coordinated checkpoint", kind)
			}
		})
	}
}
func TestIntrusionCurrentCoordinatedModelRetiresOnlyProvenOriginals(t *testing.T) {
	original, k, current := intrusionOrphanPlanFixture(t)
	g := intrusionBackendGuard{Kernel: original}
	model, orphans, op, e := intrusionRejoinCoordinatedModel(g, intrusionRejoinImageOf(k), current, "f2b-table")
	if e != nil || orphans == nil || len(orphans.Removals) != 2 || op != "retire-exact-original-and-current-duplicates" {
		t.Fatal(e, op, orphans)
	}
	if _, _, e = intrusionRejoinModel(intrusionRejoinImageOf(k), current, "f2b-table"); e == nil {
		t.Fatal("old pure model broadened")
	}
	clean := k
	clean.SaveIPv4, clean.SaveIPv6, clean.NftRuleset = model.ProjectedIPv4, model.ProjectedIPv6, model.ProjectedNft
	_, orphans, op, e = intrusionRejoinCoordinatedModel(g, intrusionRejoinImageOf(clean), current, "f2b-table")
	if e != nil || orphans != nil || op != "acknowledge-current-unique" {
		t.Fatal("new explicit current acknowledgment", e, op)
	}
}
func TestIntrusionCurrentIntentReplacementWithSameBytesRefused(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	r, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	raw := []byte("original raw intention")
	if e = intrusionBackendExclusiveWrite(r, "current.intent.json", raw); e != nil {
		t.Fatal(e)
	}
	_, p, e := intrusionRejoinRead(r, "current.intent.json", "current-intent", 1024)
	if e != nil {
		t.Fatal(e)
	}
	c := intrusionCurrentControl{record: r, raw: raw, pin: p}
	if e = c.require(); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, "replacement"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(filepath.Join(dir, "replacement"), filepath.Join(dir, "current.intent.json")); e != nil {
		t.Fatal(e)
	}
	if c.require() == nil {
		t.Fatal("same bytes different inode accepted")
	}
}
func TestIntrusionCurrentPriorPinsCountClosedNewLayout(t *testing.T) {
	pins := []intrusionRejoinPin{}
	for i := 0; i < 16; i++ {
		id := core.ID()
		for _, leaf := range append([]string{"", "checkpoint.json", "dispatch.json", "result.json"}, intrusionCurrentControlLeaves...) {
			pin := intrusionRejoinPin{Label: "prior/" + id + "/" + leaf}
			if leaf == "" {
				pin.Exists = true
				pin.Device = 1
				pin.Inode = 2
				pin.Mode = uint32(os.ModeDir | 0700)
			}
			pins = append(pins, pin)
		}
	}
	slices.SortFunc(pins, func(a, b intrusionRejoinPin) int { return strings.Compare(a.Label, b.Label) })
	if !intrusionRejoinPriorPinsValid(pins) || intrusionRejoinControlCount(pins) != 16 || len(pins) != 144 {
		t.Fatal("new exact layout")
	}
	copyPins := append([]intrusionRejoinPin{}, pins...)
	copyPins[0].Label = "prior/" + core.ID() + "/unknown"
	slices.SortFunc(copyPins, func(a, b intrusionRejoinPin) int { return strings.Compare(a.Label, b.Label) })
	if intrusionRejoinPriorPinsValid(copyPins) {
		t.Fatal("unknown record")
	}
	if reflect.DeepEqual(pins, copyPins) {
		t.Fatal("fixture")
	}
}
