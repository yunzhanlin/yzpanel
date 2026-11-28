//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"local/panel/internal/core"
)

type intrusionCurrentRecordProof struct {
	Leaf string             `json:"leaf"`
	Raw  []byte             `json:"raw"`
	Pin  intrusionRejoinPin `json:"pin"`
}
type intrusionRejoinGateProof struct {
	Format     int                           `json:"format"`
	Records    []intrusionCurrentRecordProof `json:"records"`
	SourcePins []intrusionRejoinPin          `json:"source_pins"`
	Ready      intrusionCurrentFrame         `json:"ready"`
	ReadyAt    int64                         `json:"ready_at_boottime_ns"`
	Checked    intrusionCurrentFrame         `json:"checked"`
	CheckedAt  int64                         `json:"checked_at_boottime_ns"`
}

func (l *intrusionCurrentLease) proof() (v intrusionRejoinGateProof, err error) {
	if e := l.control.require(); e != nil {
		return v, e
	}
	pins, e := l.control.currentPhasePins()
	if e != nil || !reflect.DeepEqual(pins, l.phasePins) {
		return v, errors.New("当前证明的原阶段元数据改变")
	}
	v = intrusionRejoinGateProof{Format: 1, Records: []intrusionCurrentRecordProof{}, SourcePins: l.sourcePins, Ready: l.ready, ReadyAt: l.readyAt, Checked: l.last, CheckedAt: l.lastAt}
	for _, leaf := range intrusionCurrentControlLeaves {
		raw, p, e := intrusionRejoinRead(l.control.record, leaf, leaf, intrusionBackendGuardBytes)
		if e != nil {
			return v, e
		}
		v.Records = append(v.Records, intrusionCurrentRecordProof{leaf, raw, p})
	}
	return v, nil
}

func intrusionRejoinPinsValid(pins []intrusionRejoinPin, maximum int) bool {
	if pins == nil || len(pins) > maximum {
		return false
	}
	for i, p := range pins {
		if p.Label == "" || len(p.Label) > 180 || i > 0 && p.Label <= pins[i-1].Label || p.UID != 0 || p.GID != 0 {
			return false
		}
		if !p.Exists {
			if p != (intrusionRejoinPin{Label: p.Label}) {
				return false
			}
		} else if p.Inode == 0 || p.Device == 0 || p.Mode != 0600 && p.Mode != uint32(os.ModeDir|0700) || p.Size < 0 || p.Mode == 0600 && !intrusionBackendDigestValid(p.SHA256) || p.Mode != 0600 && p.SHA256 != "" {
			return false
		}
	}
	return true
}
func intrusionRejoinPriorPinsValid(pins []intrusionRejoinPin) bool {
	if !intrusionRejoinPinsValid(pins, intrusionRejoinControlLimit*9) {
		return false
	}
	groups := map[string]map[string]intrusionRejoinPin{}
	for _, p := range pins {
		parts := strings.Split(p.Label, "/")
		if len(parts) != 3 || parts[0] != "prior" || !core.ValidID(parts[1]) {
			return false
		}
		leaf := parts[2]
		if leaf != "" && !slices.Contains(append([]string{"checkpoint.json", "dispatch.json", "result.json"}, intrusionCurrentControlLeaves...), leaf) {
			return false
		}
		if groups[parts[1]] == nil {
			groups[parts[1]] = map[string]intrusionRejoinPin{}
		}
		groups[parts[1]][leaf] = p
	}
	if len(groups) > intrusionRejoinControlLimit {
		return false
	}
	for _, leaves := range groups {
		directory := leaves[""]
		if !directory.Exists || directory.Mode != uint32(os.ModeDir|0700) {
			return false
		}
		if len(leaves) != 4 && len(leaves) != 9 {
			return false
		}
		for _, leaf := range []string{"", "checkpoint.json", "dispatch.json", "result.json"} {
			if _, ok := leaves[leaf]; !ok {
				return false
			}
		}
		if len(leaves) == 9 {
			for _, leaf := range intrusionCurrentControlLeaves {
				if _, ok := leaves[leaf]; !ok {
					return false
				}
			}
		}
	}
	return true
}

// No current process/clock/RPC/files are queried. Validate the exact recorded
// protocol and structural bindings; stored source is NEVER executed here.
func intrusionRejoinGateProofValidate(v intrusionRejoinGateProof, g intrusionBackendGuard, guard []byte, cp intrusionRejoinCheckpoint) error {
	bad := errors.New("当前协调checkpoint缺完整原意图、两阶段、源和原票据证明")
	if v.Format != 1 || len(v.Records) != 5 || !intrusionRejoinPinsValid(v.SourcePins, 6) || len(v.SourcePins) != 6 || v.CheckedAt < v.ReadyAt {
		return bad
	}
	records := map[string]intrusionCurrentRecordProof{}
	for _, r := range v.Records {
		if !slices.Contains(intrusionCurrentControlLeaves, r.Leaf) || r.Pin.Label != r.Leaf || !r.Pin.Exists || r.Pin.Mode != 0600 || r.Pin.UID != 0 || r.Pin.GID != 0 || r.Pin.Device == 0 || r.Pin.Inode == 0 || r.Pin.Size != int64(len(r.Raw)) || len(r.Raw) == 0 || len(r.Raw) > intrusionBackendGuardBytes || r.Pin.SHA256 != hardeningJournalDigest(r.Raw) {
			return bad
		}
		if _, ok := records[r.Leaf]; ok {
			return bad
		}
		records[r.Leaf] = r
	}
	ir := records["current.intent.json"]
	intent, e := intrusionCurrentControlIntentDecode(ir.Raw, g, guard, cp.Current)
	if e != nil || intent.Control != cp.ControlID || intent.Spec.Manager != cp.Manager || intent.Spec.NetNS != cp.NetNS || !reflect.DeepEqual(intent.OriginalPins, cp.OriginalPins) || !reflect.DeepEqual(intent.PriorControls, cp.PriorPins) || !intrusionRejoinPriorPinsValid(intent.PriorControls) || !intrusionRejoinPinsValid(intent.PriorModules, 16*6) {
		return bad
	}
	expected := intrusionCurrentIdentity(intent.Spec, intent.ModuleSHA256)
	lastTime, _ := time.Parse(time.RFC3339Nano, intent.At)
	for _, phase := range []string{"stage", "begin"} {
		r := records["current-"+phase+".intent.json"]
		var p struct {
			Format       int    `json:"format"`
			Control      string `json:"control"`
			IntentSHA256 string `json:"intent_sha256"`
			Phase        string `json:"phase"`
			At           string `json:"at"`
		}
		if decodeIntrusionV2JSON(r.Raw, &p) != nil || p.Format != 1 || p.Control != cp.ControlID || p.IntentSHA256 != ir.Pin.SHA256 || p.Phase != phase || !intrusionCleanupCanonicalTime(p.At) {
			return bad
		}
		at, _ := time.Parse(time.RFC3339Nano, p.At)
		if at.Before(lastTime) {
			return bad
		}
		lastTime = at
		canonical, e := intrusionBackendGuardEncode(p)
		if e != nil || !bytes.Equal(canonical, r.Raw) {
			return bad
		}
		rr := records["current-"+phase+".result.json"]
		var reply intrusionCurrentPhaseReply
		if decodeIntrusionV2JSON(rr.Raw, &reply) != nil || reply.Format != 1 || reply.Control != cp.ControlID || reply.IntentSHA256 != ir.Pin.SHA256 || reply.PhaseIntentSHA256 != r.Pin.SHA256 || !intrusionCleanupCanonicalTime(reply.At) {
			return bad
		}
		at, _ = time.Parse(time.RFC3339Nano, reply.At)
		if at.Before(lastTime) {
			return bad
		}
		lastTime = at
		canonical, e = intrusionBackendGuardEncode(reply)
		if e != nil || !bytes.Equal(canonical, rr.Raw) {
			return bad
		}
		c := intrusionCurrentControl{intent: intent}
		if c.validateReply(phase, reply.Reply) != nil {
			return bad
		}
	}
	prefix := "current/" + cp.ControlID + "/"
	name, _ := intrusionCurrentGateModuleName(cp.ControlID)
	specRaw, _ := intrusionBackendGuardEncode(intent.Spec)
	required := map[string]string{prefix: "", prefix + "lease-spec.json": core.Hash(string(specRaw)), prefix + name: intent.ModuleSHA256, prefix + "binding.json": intent.BindingSHA256, prefix + "__pycache__/": "", prefix + "__pycache__/" + strings.TrimSuffix(name, ".py") + ".cpython-311.pyc": "opaque"}
	for _, p := range v.SourcePins {
		h, ok := required[p.Label]
		if !ok || !p.Exists || h != "opaque" && p.SHA256 != h {
			return bad
		}
		if (h == "") != (p.Mode == uint32(os.ModeDir|0700)) {
			return bad
		}
	}
	for _, item := range []struct {
		frame intrusionCurrentFrame
		phase string
		at    int64
	}{{v.Ready, "ready", v.ReadyAt}, {v.Checked, "checked", v.CheckedAt}} {
		raw, e := json.Marshal(item.frame)
		if e != nil {
			return bad
		}
		if _, e = intrusionCurrentFrameDecode(raw, intent.Spec, intent.ModuleSHA256, item.phase, item.at); e != nil {
			return bad
		}
	}
	if !reflect.DeepEqual(v.Ready.Rows, v.Checked.Rows) || !reflect.DeepEqual(v.Ready.Wire, v.Checked.Wire) || !reflect.DeepEqual(v.Checked.Wire, cp.Current.Timing) || v.Ready.PID != expected.PID || v.Checked.Start != expected.Start {
		return bad
	}
	iat, _ := time.Parse(time.RFC3339Nano, intent.At)
	cat, _ := time.Parse(time.RFC3339Nano, cp.At)
	if cat.Before(iat) || cat.Before(lastTime) {
		return bad
	}
	return nil
}

func intrusionRejoinCoordinatedModel(g intrusionBackendGuard, image intrusionRejoinImage, current intrusionBackendObservation, target string) (model intrusionLegacyDuplicatePlan, orphans *intrusionLegacyOrphanPlan, operation string, err error) {
	model, operation, err = intrusionRejoinModel(image, current, target)
	if err == nil {
		return model, nil, operation, nil
	}
	model, orphans, err = planIntrusionLegacyOrphanRetirement(g.Kernel, image.kernel(), current.SSHPorts, current.Timing, target)
	if err != nil {
		return model, nil, "", err
	}
	return model, orphans, "retire-exact-original-and-current-duplicates", nil
}
func intrusionRejoinNativeOperation(op string) bool {
	return op == "remove-exact-current-duplicates" || op == "retire-exact-original-and-current-duplicates"
}
