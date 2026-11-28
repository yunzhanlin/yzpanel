//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"time"

	"local/panel/internal/core"
)

type intrusionRejoinImage struct {
	Save4  []byte `json:"save4"`
	Save6  []byte `json:"save6"`
	Nft    []byte `json:"nft"`
	Tables []byte `json:"tables"`
}

func (v intrusionRejoinImage) kernel() intrusionBackendKernelObservation {
	return intrusionBackendKernelObservation{SaveIPv4: v.Save4, SaveIPv6: v.Save6, NftRuleset: v.Nft, NftTables: v.Tables}
}
func intrusionRejoinImageOf(k intrusionBackendKernelObservation) intrusionRejoinImage {
	return intrusionRejoinImage{k.SaveIPv4, k.SaveIPv6, k.NftRuleset, k.NftTables}
}

type intrusionRejoinCheckpoint struct {
	Format               int                            `json:"format"`
	ID                   string                         `json:"id"`
	Attempt              string                         `json:"attempt"`
	ControlID            string                         `json:"control_id"`
	Operation            string                         `json:"operation"`
	GuardSHA256          string                         `json:"guard_sha256"`
	DecisionSHA256       string                         `json:"decision_sha256"`
	ArmSHA256            string                         `json:"arm_sha256"`
	FenceSHA256          string                         `json:"fence_sha256"`
	ObservationSHA256    string                         `json:"observation_sha256"`
	HandoffSHA256        string                         `json:"handoff_sha256"`
	OriginalResultState  string                         `json:"original_result_state"`
	OriginalResultSHA256 string                         `json:"original_result_sha256"`
	Manager              intrusionRejoinManagerIdentity `json:"manager"`
	Current              intrusionBackendObservation    `json:"current"`
	Image                intrusionRejoinImage           `json:"image"`
	Model                intrusionLegacyDuplicatePlan   `json:"model"`
	OriginalPins         []intrusionRejoinPin           `json:"original_pins"`
	PriorPins            []intrusionRejoinPin           `json:"prior_pins"`
	NetNS                uint64                         `json:"netns"`
	Generation           uint32                         `json:"generation"`
	At                   string                         `json:"at"`
	CurrentGate          *intrusionRejoinGateProof      `json:"current_gate,omitempty"`
	OriginalOrphans      *intrusionLegacyOrphanPlan     `json:"original_orphans,omitempty"`
}
type intrusionRejoinDispatch struct {
	Format           int    `json:"format"`
	ID               string `json:"id"`
	Attempt          string `json:"attempt"`
	ControlID        string `json:"control_id"`
	CheckpointSHA256 string `json:"checkpoint_sha256"`
	Operation        string `json:"operation"`
	Generation       uint32 `json:"generation"`
	At               string `json:"at"`
}
type intrusionRejoinResult struct {
	Format                int                            `json:"format"`
	ID                    string                         `json:"id"`
	Attempt               string                         `json:"attempt"`
	ControlID             string                         `json:"control_id"`
	CheckpointSHA256      string                         `json:"checkpoint_sha256"`
	DispatchSHA256        string                         `json:"dispatch_sha256"`
	State                 string                         `json:"state"`
	Generation            uint32                         `json:"generation"`
	Manager               intrusionRejoinManagerIdentity `json:"manager"`
	NativeCommitConfirmed bool                           `json:"native_commit_confirmed"`
	OriginalResultState   string                         `json:"original_result_state"`
	OriginalResultSHA256  string                         `json:"original_result_sha256"`
	RulesetSHA256         string                         `json:"ruleset_sha256"`
	At                    string                         `json:"at"`
}
type intrusionRejoinStatus struct {
	State                 string                     `json:"state"`
	CurrentControlRecords []intrusionRejoinPin       `json:"current_control_records,omitempty"`
	Checkpoint            *intrusionRejoinCheckpoint `json:"checkpoint,omitempty"`
	Dispatch              *intrusionRejoinDispatch   `json:"dispatch,omitempty"`
	Result                *intrusionRejoinResult     `json:"result,omitempty"`
	CheckpointSHA256      string                     `json:"checkpoint_sha256"`
	DispatchSHA256        string                     `json:"dispatch_sha256"`
	ResultSHA256          string                     `json:"result_sha256"`
	MutationSentThisCall  bool                       `json:"mutation_sent_this_call"`
	OriginalGuardReleased bool                       `json:"original_guard_released"`
	GlobalTerminalWritten bool                       `json:"global_terminal_written"`
}

var errIntrusionRejoinCurrentKernel = errors.New("当前旧防护内核与完整运行观察不一致")

func intrusionRejoinModel(image intrusionRejoinImage, current intrusionBackendObservation, target string) (intrusionLegacyDuplicatePlan, string, error) {
	k := image.kernel()
	model, e := planIntrusionLegacyDuplicateRepair(k, current.SSHPorts, current.Timing, target)
	if e == nil {
		return model, "remove-exact-current-duplicates", nil
	}
	// A new explicit control may acknowledge CURRENT uniqueness after an old
	// reply/record was lost. This does not prove or replay that old mutation.
	bans, err := intrusionRejoinBans(current)
	if err != nil {
		return model, "", err
	}
	v4, e4 := inspectIntrusionLegacySave(k.SaveIPv4, "ip", current.SSHPorts, bans, "active")
	v6, e6 := inspectIntrusionLegacySave(k.SaveIPv6, "ip6", current.SSHPorts, bans, "active")
	if e4 != nil {
		return model, "", fmt.Errorf("%w（IPv4）：%v", errIntrusionRejoinCurrentKernel, e4)
	}
	if e6 != nil {
		return model, "", fmt.Errorf("%w（IPv6）：%v", errIntrusionRejoinCurrentKernel, e6)
	}
	rules, er := intrusionBackendRulesetIdentity(k.NftRuleset, target, v4, v6)
	dir, ed := intrusionDirectoryIdentity(k.NftTables, target)
	if er != nil {
		return model, "", fmt.Errorf("%w（完整nft规则集）：%v", errIntrusionRejoinCurrentKernel, er)
	}
	if ed != nil {
		return model, "", fmt.Errorf("%w（完整nft目录）：%v", errIntrusionRejoinCurrentKernel, ed)
	}
	if absent := intrusionNftTableKnownAbsent(k.NftTables, target); absent != nil {
		return model, "", fmt.Errorf("%w（原目标表）：%v", errIntrusionRejoinCurrentKernel, absent)
	}
	return intrusionLegacyDuplicatePlan{Removals: []intrusionLegacyRuleRemoval{}, ProjectedIPv4: k.SaveIPv4, ProjectedIPv6: k.SaveIPv6, ProjectedNft: k.NftRuleset, IPv4: v4, IPv6: v6, RulesetSHA256: rules, DirectorySHA256: dir}, "acknowledge-current-unique", nil
}
func intrusionRejoinBans(current intrusionBackendObservation) ([]netip.Addr, error) {
	raw, e := json.Marshal(current.Timing)
	if e != nil {
		return nil, e
	}
	rows, e := intrusionLiveBansDecode(raw, current.Legacy.PID, current.Legacy.ProcessStart)
	if e != nil {
		return nil, e
	}
	out := []netip.Addr{}
	for _, row := range rows {
		out = append(out, row.Address)
	}
	return out, nil
}
func intrusionRejoinModelSame(a, b intrusionLegacyDuplicatePlan) bool {
	return reflect.DeepEqual(a.Removals, b.Removals) && a.IPv4.PolicySHA256 == b.IPv4.PolicySHA256 && a.IPv6.PolicySHA256 == b.IPv6.PolicySHA256 && a.RulesetSHA256 == b.RulesetSHA256 && a.DirectorySHA256 == b.DirectorySHA256
}
func intrusionRejoinCheckpointDecode(raw []byte, g intrusionBackendGuard, guard []byte, control string) (v intrusionRejoinCheckpoint, err error) {
	bad := errors.New("明确恢复checkpoint不完整、非规范或未绑定原任务")
	if len(raw) == 0 || len(raw) > intrusionBackendGuardBytes || decodeIntrusionV2JSON(raw, &v) != nil || (v.Format != 1 && v.Format != 2) || v.ID != g.ID || v.Attempt != g.Attempt || v.ControlID != control || !core.ValidID(control) || control == g.ID || control == g.Attempt || v.GuardSHA256 != hardeningJournalDigest(guard) || v.NetNS == 0 || v.Generation == 0 || v.Generation == ^uint32(0) || !intrusionCleanupCanonicalTime(v.At) {
		return v, bad
	}
	for _, hash := range []string{v.DecisionSHA256, v.ArmSHA256, v.FenceSHA256, v.ObservationSHA256, v.HandoffSHA256} {
		if !intrusionBackendDigestValid(hash) {
			return v, bad
		}
	}
	if v.OriginalResultState != "missing" && v.OriginalResultState != "partial_unknown" && v.OriginalResultState != "confirmed" || v.OriginalResultState == "missing" && v.OriginalResultSHA256 != "" || v.OriginalResultState != "missing" && !intrusionBackendDigestValid(v.OriginalResultSHA256) {
		return v, bad
	}
	p, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if e != nil || !intrusionRejoinedStaticEqual(p.Observation, v.Current) || v.Current.Legacy.PID == g.Kernel.CurrentTiming.PID && v.Current.Legacy.ProcessStart == g.Kernel.CurrentTiming.ProcessStart || !intrusionRejoinManagerValid(v.Manager, v.Current) {
		return v, bad
	}
	var model intrusionLegacyDuplicatePlan
	var op string
	if v.Format == 1 {
		if v.CurrentGate != nil || v.OriginalOrphans != nil {
			return v, bad
		}
		model, op, e = intrusionRejoinModel(v.Image, v.Current, p.TargetPolicy.Table)
	} else {
		if v.CurrentGate == nil || intrusionRejoinGateProofValidate(*v.CurrentGate, g, guard, v) != nil {
			return v, bad
		}
		var orphans *intrusionLegacyOrphanPlan
		model, orphans, op, e = intrusionRejoinCoordinatedModel(g, v.Image, v.Current, p.TargetPolicy.Table)
		if !reflect.DeepEqual(orphans, v.OriginalOrphans) || !intrusionRejoinPriorPinsValid(v.PriorPins) {
			return v, bad
		}
	}
	if e != nil || op != v.Operation || !reflect.DeepEqual(model, v.Model) {
		return v, bad
	}
	bans, e := intrusionRejoinBans(v.Current)
	if e != nil {
		return v, bad
	}
	phase, e := inspectIntrusionBackendPhaseKernel(g, model.ProjectedIPv4, model.ProjectedIPv6, model.ProjectedNft, v.Image.Tables, bans, "staged")
	if e != nil || phase.TargetPresent {
		return v, bad
	}
	for index, pins := range [][]intrusionRejoinPin{v.OriginalPins, v.PriorPins} {
		maximum := 64
		if v.Format == 2 && index == 1 {
			maximum = intrusionRejoinControlLimit * 9
		}
		if pins == nil || len(pins) > maximum {
			return v, bad
		}
		for i, pin := range pins {
			if pin.Label == "" || len(pin.Label) > 160 || i > 0 && pin.Label <= pins[i-1].Label || pin.UID != 0 || pin.GID != 0 {
				return v, bad
			}
			if !pin.Exists {
				if pin != (intrusionRejoinPin{Label: pin.Label}) {
					return v, bad
				}
			} else if pin.Inode == 0 || pin.Device == 0 || pin.Mode != 0600 && pin.Mode != uint32(os.ModeDir|0700) || pin.Size < 0 || pin.Mode == 0600 && !intrusionBackendDigestValid(pin.SHA256) || pin.Mode != 0600 && pin.SHA256 != "" {
				return v, bad
			}
		}
	}
	if len(v.OriginalPins) == 0 {
		return v, bad
	}
	pinsByLabel := map[string]intrusionRejoinPin{}
	for _, pin := range v.OriginalPins {
		pinsByLabel[pin.Label] = pin
	}
	for label, hash := range map[string]string{"module/target-detach.intent.json": v.DecisionSHA256, "observer/arm.json": v.ArmSHA256, "observer/fence.json": v.FenceSHA256, "observer/observation.json": v.ObservationSHA256, "module/ticket-handoff.json": v.HandoffSHA256, "security/" + intrusionPendingName: v.GuardSHA256} {
		pin, ok := pinsByLabel[label]
		if !ok || !pin.Exists || pin.SHA256 != hash {
			return v, bad
		}
	}
	oldResult, ok := pinsByLabel["module/target-detach.result.json"]
	if !ok || oldResult.Exists != (v.OriginalResultState != "missing") || oldResult.Exists && oldResult.SHA256 != v.OriginalResultSHA256 || v.OriginalResultState == "confirmed" && oldResult.Size == 0 {
		return v, bad
	}
	at, _ := time.Parse(time.RFC3339Nano, v.At)
	started, _ := time.Parse(time.RFC3339Nano, g.StartedAt)
	encoded, e := intrusionBackendGuardEncode(v)
	if e != nil || !bytes.Equal(encoded, raw) || at.Before(started) {
		return v, bad
	}
	return v, nil
}

// Same-control requests only inspect these original files, even when empty or
// prepared-without-dispatch. No process/RPC/kernel read, timestamp refresh or
// second mutation is performed by this observer.
func readIntrusionRejoinStatus(root *os.Root, g intrusionBackendGuard, guard []byte, control string) (out intrusionRejoinStatus, err error) {
	out.State = "control_created_checkpoint_unknown"
	for _, leaf := range intrusionCurrentControlLeaves {
		_, pin, e := intrusionRejoinRead(root, leaf, leaf, intrusionBackendGuardBytes)
		if e != nil {
			return out, e
		}
		if pin.Exists {
			out.CurrentControlRecords = append(out.CurrentControlRecords, pin)
		}
	}
	if len(out.CurrentControlRecords) > 0 {
		out.State = "current_control_records_present_checkpoint_unknown_never_replay"
	}
	raw, pin, e := intrusionRejoinRead(root, "checkpoint.json", "checkpoint", intrusionBackendGuardBytes)
	if e != nil {
		return out, e
	}
	draw, dp, e := intrusionRejoinRead(root, "dispatch.json", "dispatch", 8192)
	if e != nil {
		return out, e
	}
	rraw, rp, e := intrusionRejoinRead(root, "result.json", "result", 8192)
	if e != nil {
		return out, e
	}
	if dp.Exists {
		out.DispatchSHA256 = dp.SHA256
	}
	if rp.Exists {
		out.ResultSHA256 = rp.SHA256
	}
	if !pin.Exists {
		if dp.Exists || rp.Exists {
			out.State = "checkpoint_missing_with_orphan_records_unknown"
		}
		return out, nil
	}
	out.CheckpointSHA256 = pin.SHA256
	v, e := intrusionRejoinCheckpointDecode(raw, g, guard, control)
	if e != nil {
		out.State = "checkpoint_partial_or_invalid_unknown"
		return out, nil
	}
	out.Checkpoint = &v
	out.State = "checkpoint_prepared_requires_new_explicit_control"
	if !dp.Exists {
		if rp.Exists {
			return out, errors.New("恢复结果缺原派发记录")
		}
		return out, nil
	}
	out.DispatchSHA256 = dp.SHA256
	out.State = "dispatch_unknown_never_replay"
	var d intrusionRejoinDispatch
	if len(draw) == 0 || decodeIntrusionV2JSON(draw, &d) != nil {
		return out, nil
	}
	canonical, e := intrusionBackendGuardEncode(d)
	if e != nil || !bytes.Equal(draw, canonical) || d.Format != 1 || d.ID != g.ID || d.Attempt != g.Attempt || d.ControlID != control || d.CheckpointSHA256 != pin.SHA256 || d.Operation != v.Operation || d.Generation != v.Generation || !intrusionCleanupCanonicalTime(d.At) {
		return out, nil
	}
	out.Dispatch = &d
	t0, _ := time.Parse(time.RFC3339Nano, v.At)
	t1, _ := time.Parse(time.RFC3339Nano, d.At)
	if t1.Before(t0) {
		return out, errors.New("原派发时间早于完整checkpoint")
	}
	if !rp.Exists {
		return out, nil
	}
	out.ResultSHA256 = rp.SHA256
	var r intrusionRejoinResult
	if len(rraw) == 0 || decodeIntrusionV2JSON(rraw, &r) != nil {
		return out, nil
	}
	canonical, e = intrusionBackendGuardEncode(r)
	wantGeneration := v.Generation
	if intrusionRejoinNativeOperation(d.Operation) {
		wantGeneration++
	}
	if e != nil || !bytes.Equal(rraw, canonical) || r.Format != 1 || r.ID != g.ID || r.Attempt != g.Attempt || r.ControlID != control || r.CheckpointSHA256 != pin.SHA256 || r.DispatchSHA256 != dp.SHA256 || r.Manager != v.Manager || r.Generation != wantGeneration || r.NativeCommitConfirmed != intrusionRejoinNativeOperation(d.Operation) || r.OriginalResultState != v.OriginalResultState || r.OriginalResultSHA256 != v.OriginalResultSHA256 || r.State != "current_legacy_unique_pending_original_recovery" || r.RulesetSHA256 != v.Model.RulesetSHA256 || !intrusionCleanupCanonicalTime(r.At) {
		return out, nil
	}
	t2, _ := time.Parse(time.RFC3339Nano, r.At)
	if t1.Before(t0) || t2.Before(t1) {
		return out, errors.New("原恢复记录时间顺序不完整")
	}
	out.Result = &r
	out.State = r.State
	return out, nil
}
