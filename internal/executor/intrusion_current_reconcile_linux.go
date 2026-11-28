//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"time"

	"local/panel/internal/core"
)

// A fixed original-job Root path, not a caller-selected RPC/native recipe.
// It restores CURRENT legacy uniqueness only; the original pending, unknown
// result and global Core terminal remain independent recovery responsibilities.
func (s *Service) repairIntrusionLegacyCoordinated(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, control string) (out intrusionRejoinStatus, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !core.ValidID(control) || control == g.ID || control == g.Attempt {
		return out, errors.New("恢复缺独立明确控制身份")
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	parent, e := s.intrusionRejoinRoot(g, false)
	if e == nil {
		defer parent.Close()
		if _, e = intrusionRejoinInventory(parent, control); e != nil {
			return out, e
		}
		child, _, e := intrusionBackendOpenPrivate(parent, control, false)
		if e == nil {
			defer child.Close()
			return readIntrusionRejoinStatus(child, g, raw, control)
		}
		if !errors.Is(e, os.ErrNotExist) {
			return out, e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return out, e
	}
	if s.Config.SystemRoot != "/" {
		return out, errors.New("当前协调恢复仅允许实际系统根")
	}
	if _, e = s.intrusionOriginalProcessGone(g.Kernel.CurrentTiming.PID, g.Kernel.CurrentTiming.ProcessStart); e != nil {
		return out, e
	}
	p, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if e != nil {
		return out, e
	}
	var history intrusionTargetDetachObservation
	boundary, e := s.readIntrusionBackendRecoveryRecords(ctx, lock, g, raw, func(module *os.Root, binding intrusionTicketBinding) (intrusionBackendPhaseObservation, *intrusionTargetOriginEvidence, error) {
		var e error
		history, e = s.readIntrusionRejoinHistory(module, g, raw)
		return intrusionBackendPhaseObservation{}, nil, e
	})
	if e != nil {
		return out, e
	}
	defer boundary.Close()
	for _, r := range history.ResumeChain {
		if r.Intent.ControlID == control {
			return out, errors.New("不能复用原移除控制")
		}
	}
	if history.CurrentConfirmation != nil && history.CurrentConfirmation.ControlID == control {
		return out, errors.New("不能复用原当前确认")
	}
	initial, e := s.observeIntrusionBackend(ctx)
	if e != nil || !intrusionRejoinedStaticEqual(p.Observation, initial) {
		return out, errors.New("当前完整静态配置未保持原准备")
	}
	manager, e := s.readIntrusionRejoinManager(ctx, initial)
	if e != nil {
		return out, e
	}
	lease, e := s.openIntrusionCurrentLease(ctx, lock, g, raw, initial, manager, control, &boundary)
	if e != nil {
		return out, e
	}
	defer lease.Close()
	channel, e := openIntrusionNftCAS()
	if e != nil {
		return out, e
	}
	defer channel.Close()
	generation, e := channel.generation(ctx)
	if e != nil {
		return out, e
	}
	if e = lease.Check(ctx); e != nil {
		return out, e
	}
	current, static, e := s.observeIntrusionCurrentLocked(ctx, lease.spec, lease.control.intent.ModuleSHA256, lease.last)
	if e != nil || !intrusionRejoinedStaticEqual(p.Observation, current) {
		return out, errors.New("锁内当前完整静态配置与原准备不同")
	}
	one, e := s.readIntrusionBackendKernelSample(ctx, p.TargetPolicy.Table)
	if e != nil {
		return out, e
	}
	two, e := s.readIntrusionBackendKernelSample(ctx, p.TargetPolicy.Table)
	if e != nil {
		return out, e
	}
	if e = lease.Check(ctx); e != nil {
		return out, e
	}
	again, staticAgain, e := s.observeIntrusionCurrentLocked(ctx, lease.spec, lease.control.intent.ModuleSHA256, lease.last)
	if e != nil || !reflect.DeepEqual(current, again) || !reflect.DeepEqual(static, staticAgain) {
		return out, errors.New("协调内完整静态配置或当前计时在成对采样中改变")
	}
	model1, orphans1, op1, e := intrusionRejoinCoordinatedModel(g, intrusionRejoinImageOf(one), current, p.TargetPolicy.Table)
	if e != nil {
		return out, e
	}
	model, orphans, operation, e := intrusionRejoinCoordinatedModel(g, intrusionRejoinImageOf(two), current, p.TargetPolicy.Table)
	if e != nil || operation != op1 || !intrusionRejoinModelSame(model1, model) || !reflect.DeepEqual(orphans1, orphans) {
		return out, errors.New("当前联合恢复模型在成对内核采样中改变")
	}
	bans, e := intrusionRejoinBans(current)
	if e != nil {
		return out, e
	}
	phase, e := inspectIntrusionBackendPhaseKernel(g, model.ProjectedIPv4, model.ProjectedIPv6, model.ProjectedNft, two.NftTables, bans, "staged")
	if e != nil || phase.TargetPresent {
		return out, errors.New("联合恢复模型未保持原完整非受管范围")
	}
	if e = s.requireIntrusionCurrentLease(ctx, lock, g, raw, &boundary, lease); e != nil {
		return out, e
	}
	check, e := channel.generation(ctx)
	if e != nil || check != generation {
		return out, errors.New("协调成对采样后内核代次改变")
	}
	proof, e := lease.proof()
	if e != nil {
		return out, e
	}
	cp := intrusionRejoinCheckpoint{Format: 2, ID: g.ID, Attempt: g.Attempt, ControlID: control, Operation: operation, GuardSHA256: hardeningJournalDigest(raw), DecisionSHA256: history.DecisionSHA256, ArmSHA256: boundary.ArmSHA256, FenceSHA256: boundary.FenceSHA256, ObservationSHA256: boundary.ObservationSHA256, HandoffSHA256: boundary.ReceiptSHA256, OriginalResultState: history.ResultState, OriginalResultSHA256: history.ResultSHA256, Manager: manager, Current: current, Image: intrusionRejoinImageOf(two), Model: model, OriginalPins: lease.control.intent.OriginalPins, PriorPins: lease.control.intent.PriorControls, NetNS: lease.spec.NetNS, Generation: generation, At: core.Now(), CurrentGate: &proof, OriginalOrphans: orphans}
	encoded, e := intrusionBackendGuardEncode(cp)
	if e != nil {
		return out, e
	}
	if _, e = intrusionRejoinCheckpointDecode(encoded, g, raw, control); e != nil {
		return out, e
	}
	child := lease.control.record
	if e = intrusionBackendExclusiveWrite(child, "checkpoint.json", encoded); e != nil {
		return out, e
	}
	saved, pin, e := intrusionRejoinRead(child, "checkpoint.json", "checkpoint", intrusionBackendGuardBytes)
	if e != nil || !pin.Exists || !bytes.Equal(saved, encoded) {
		return out, errors.New("协调恢复checkpoint未完整原件读回")
	}
	requireCheckpoint := func() error {
		data, p, e := intrusionRejoinRead(child, "checkpoint.json", "checkpoint", intrusionBackendGuardBytes)
		if e != nil || p != pin || !bytes.Equal(saved, data) {
			return errors.New("协调恢复原checkpoint身份改变")
		}
		return nil
	}
	// This mandatory first readback is the natural external checkpoint cut
	// boundary. There are no public fault flags or callbacks in the writer.
	if e = s.requireIntrusionCurrentLease(ctx, lock, g, raw, &boundary, lease); e != nil {
		return out, e
	}
	if e = requireCheckpoint(); e != nil {
		return out, e
	}
	check, e = channel.generation(ctx)
	if e != nil || check != generation {
		return out, errors.New("协调派发前原内核代次改变")
	}
	dispatch := intrusionRejoinDispatch{1, g.ID, g.Attempt, control, pin.SHA256, operation, generation, core.Now()}
	draw, e := intrusionBackendGuardEncode(dispatch)
	if e != nil {
		return out, e
	}
	if e = intrusionBackendExclusiveWrite(child, "dispatch.json", draw); e != nil {
		return out, e
	}
	stored, dp, e := intrusionRejoinRead(child, "dispatch.json", "dispatch", 8192)
	if e != nil || !dp.Exists || !bytes.Equal(stored, draw) {
		return out, errors.New("协调原派发记录未知，未发送")
	}
	requireDispatch := func() error {
		if e := requireCheckpoint(); e != nil {
			return e
		}
		data, p, e := intrusionRejoinRead(child, "dispatch.json", "dispatch", 8192)
		if e != nil || p != dp || !bytes.Equal(data, stored) {
			return errors.New("协调原派发记录身份改变")
		}
		return nil
	}
	if e = s.requireIntrusionCurrentLease(ctx, lock, g, raw, &boundary, lease); e != nil {
		return out, e
	}
	if e = requireDispatch(); e != nil {
		return out, e
	}
	committed := generation
	switch operation {
	case "retire-exact-original-and-current-duplicates":
		if orphans == nil {
			return out, errors.New("联合恢复缺确切原残留许可")
		}
		out.MutationSentThisCall = true
		committed, e = channel.deleteLegacyRetirement(ctx, generation, *orphans, model.Removals)
	case "remove-exact-current-duplicates":
		out.MutationSentThisCall = true
		committed, e = channel.deleteLegacyRules(ctx, generation, model.Removals)
	case "acknowledge-current-unique":
	default:
		return out, errors.New("未知当前协调操作")
	}
	if e != nil {
		return out, intrusionNftCASFailure(e)
	}
	if e = lease.Check(ctx); e != nil {
		return out, e
	}
	postCurrent, postStatic, e := s.observeIntrusionCurrentLocked(ctx, lease.spec, lease.control.intent.ModuleSHA256, lease.last)
	if e != nil || !reflect.DeepEqual(postCurrent, current) || !reflect.DeepEqual(postStatic, static) {
		return out, errors.New("原生恢复后完整静态/当前票据改变，未确认")
	}
	// Strict actual post-state on two complete kernel observations. Projected
	// inputs are never supplied to the native executor or used as actual output.
	for i := 0; i < 2; i++ {
		post, e := s.readIntrusionBackendKernelSample(ctx, p.TargetPolicy.Table)
		if e != nil {
			return out, e
		}
		unique, op, e := intrusionRejoinModel(intrusionRejoinImageOf(post), current, p.TargetPolicy.Table)
		if e != nil || op != "acknowledge-current-unique" || unique.IPv4.PolicySHA256 != model.IPv4.PolicySHA256 || unique.IPv6.PolicySHA256 != model.IPv6.PolicySHA256 || unique.RulesetSHA256 != model.RulesetSHA256 || unique.DirectorySHA256 != model.DirectorySHA256 {
			return out, errors.New("协调原生恢复后完整图像非确切唯一保护")
		}
		phase, e := inspectIntrusionBackendPhaseKernel(g, post.SaveIPv4, post.SaveIPv6, post.NftRuleset, post.NftTables, bans, "staged")
		if e != nil || phase.TargetPresent {
			return out, errors.New("协调恢复后原非受管范围未保持")
		}
	}
	if e = s.requireIntrusionCurrentLease(ctx, lock, g, raw, &boundary, lease); e != nil {
		return out, e
	}
	if e = requireDispatch(); e != nil {
		return out, e
	}
	final, e := channel.generation(ctx)
	if e != nil || final != committed {
		return out, errors.New("协调恢复后内核代次改变，未确认")
	}
	result := intrusionRejoinResult{1, g.ID, g.Attempt, control, pin.SHA256, dp.SHA256, "current_legacy_unique_pending_original_recovery", committed, manager, intrusionRejoinNativeOperation(operation), cp.OriginalResultState, cp.OriginalResultSHA256, model.RulesetSHA256, core.Now()}
	rraw, e := intrusionBackendGuardEncode(result)
	if e != nil {
		return out, e
	}
	if e = intrusionBackendExclusiveWrite(child, "result.json", rraw); e != nil {
		return out, e
	}
	verified, e := readIntrusionRejoinStatus(child, g, raw, control)
	if e != nil || verified.Result == nil {
		return out, errors.New("协调恢复结果未完整原件读回")
	}
	verified.MutationSentThisCall = out.MutationSentThisCall
	return verified, nil
}
