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

type intrusionRejoinManagerReader func(context.Context, intrusionBackendObservation) (intrusionRejoinManagerIdentity, error)
type intrusionRejoinCandidate struct {
	Current   intrusionBackendObservation
	Manager   intrusionRejoinManagerIdentity
	Image     intrusionRejoinImage
	Model     intrusionLegacyDuplicatePlan
	Operation string
	Original  intrusionTargetDetachObservation
	Pins      []intrusionRejoinPin
	boundary  intrusionBackendRecoveryBoundary
}

func (c *intrusionRejoinCandidate) Close() error { return c.boundary.Close() }

func (s *Service) observeIntrusionRejoinCandidate(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, manager intrusionRejoinManagerReader) (out intrusionRejoinCandidate, err error) {
	if manager == nil || s.Config.Inspect == nil || ctx.Err() != nil {
		return out, errors.New("缺新服务完整只读观察器")
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	if _, err = s.intrusionOriginalProcessGone(g.Kernel.CurrentTiming.PID, g.Kernel.CurrentTiming.ProcessStart); err != nil {
		return out, err
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return out, err
	}
	b, err := s.readIntrusionBackendRecoveryRecords(ctx, lock, g, raw, func(module *os.Root, binding intrusionTicketBinding) (intrusionBackendPhaseObservation, *intrusionTargetOriginEvidence, error) {
		var e error
		out.Original, e = s.readIntrusionRejoinHistory(module, g, raw)
		if e != nil {
			return intrusionBackendPhaseObservation{}, nil, e
		}
		out.Current, e = s.observeIntrusionBackend(ctx)
		if e != nil || !intrusionRejoinedStaticEqual(p.Observation, out.Current) || out.Current.Legacy.PID == g.Kernel.CurrentTiming.PID && out.Current.Legacy.ProcessStart == g.Kernel.CurrentTiming.ProcessStart {
			return intrusionBackendPhaseObservation{}, nil, errors.New("新服务完整静态配置或独立生命期未核实")
		}
		out.Manager, e = manager(ctx, out.Current)
		if e != nil || !intrusionRejoinManagerValid(out.Manager, out.Current) {
			return intrusionBackendPhaseObservation{}, nil, errors.New("新服务缺实际管理器实例绑定")
		}
		first, e := s.readIntrusionBackendKernelSample(ctx, p.TargetPolicy.Table)
		if e != nil {
			return intrusionBackendPhaseObservation{}, nil, e
		}
		second, e := s.readIntrusionBackendKernelSample(ctx, p.TargetPolicy.Table)
		if e != nil {
			return intrusionBackendPhaseObservation{}, nil, e
		}
		again, e := s.observeIntrusionBackend(ctx)
		if e != nil || !reflect.DeepEqual(again, out.Current) {
			return intrusionBackendPhaseObservation{}, nil, errors.New("新服务完整运行/当前计时在成对采样中改变")
		}
		m, e := manager(ctx, again)
		if e != nil || m != out.Manager {
			return intrusionBackendPhaseObservation{}, nil, errors.New("新服务管理器实例在采样中改变")
		}
		one, op1, e := intrusionRejoinModel(intrusionRejoinImageOf(first), out.Current, p.TargetPolicy.Table)
		if e != nil {
			return intrusionBackendPhaseObservation{}, nil, e
		}
		two, op2, e := intrusionRejoinModel(intrusionRejoinImageOf(second), out.Current, p.TargetPolicy.Table)
		if e != nil || op1 != op2 || !intrusionRejoinModelSame(one, two) {
			return intrusionBackendPhaseObservation{}, nil, errors.New("完整当前内核修复模型在采样中改变")
		}
		bans, e := intrusionRejoinBans(out.Current)
		if e != nil {
			return intrusionBackendPhaseObservation{}, nil, e
		}
		phase, e := inspectIntrusionBackendPhaseKernel(g, two.ProjectedIPv4, two.ProjectedIPv6, two.ProjectedNft, second.NftTables, bans, "staged")
		if e != nil || phase.TargetPresent {
			return intrusionBackendPhaseObservation{}, nil, errors.New("当前模型未保留完整原非受管策略或目标仍存在")
		}
		out.Image, out.Model, out.Operation = intrusionRejoinImageOf(second), two, op2
		out.Pins, e = s.intrusionRejoinOriginalPins(g, raw, out.Original)
		if e != nil {
			return intrusionBackendPhaseObservation{}, nil, e
		}
		return intrusionBackendPhaseObservation{}, nil, nil
	})
	if err != nil {
		return out, err
	}
	defer func() {
		if err != nil {
			b.Close()
		}
	}()
	d := out.Original.Decision
	if d.GuardSHA256 != b.GuardSHA256 || d.ArmSHA256 != b.ArmSHA256 || d.FenceSHA256 != b.FenceSHA256 || d.ObservationSHA256 != b.ObservationSHA256 || d.NetNS != intrusionTargetNetNS() {
		return out, errors.New("新恢复模型不属于原完整独立边界")
	}
	out.boundary = b
	return out, ctx.Err()
}

func (s *Service) requireIntrusionRejoinControlCurrent(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, parent *os.Root, cp intrusionRejoinCheckpoint, candidate *intrusionRejoinCandidate, manager intrusionRejoinManagerReader) error {
	if e := s.intrusionBackendGuardRequire(lock, g, raw); e != nil {
		return e
	}
	if cp.NetNS != intrusionTargetNetNS() || candidate.boundary.lease == nil {
		return errors.New("原恢复执行锁或命名空间未保留")
	}
	prior, e := intrusionRejoinInventory(parent, cp.ControlID)
	if e != nil || !reflect.DeepEqual(prior, cp.PriorPins) {
		return errors.New("先前明确控制历史改变")
	}
	module, _, e := s.intrusionTicketRoot(g, false)
	if e != nil {
		return e
	}
	defer module.Close()
	history, e := s.readIntrusionRejoinHistory(module, g, raw)
	if e != nil {
		return e
	}
	pins, e := s.intrusionRejoinOriginalPins(g, raw, history)
	if e != nil || !reflect.DeepEqual(pins, cp.OriginalPins) {
		return errors.New("原任务完整历史/空结果/元数据在恢复期间改变")
	}
	binding, e := s.readIntrusionTicketBinding(module, g, raw)
	if e != nil {
		return e
	}
	info, e := candidate.boundary.lease.Stat()
	visible, ve := module.Lstat("dispatch.lock")
	if e != nil || ve != nil || !intrusionTicketLeaseInfo(info, binding) || !intrusionTicketLeaseInfo(visible, binding) {
		return errors.New("原恢复EX执行锁身份改变")
	}
	if _, e = s.intrusionOriginalProcessGone(g.Kernel.CurrentTiming.PID, g.Kernel.CurrentTiming.ProcessStart); e != nil {
		return e
	}
	m, e := manager(ctx, cp.Current)
	if e != nil || m != cp.Manager {
		return errors.New("明确恢复已绑定的新管理器/进程生命期改变")
	}
	return ctx.Err()
}

// Normal production entry: the manager reader is fixed to real systemd/proc.
// Internal dependency factoring is for compiled tests, never a request option.
// This still does not finalize the original job, retention, guard or Core row.
func (s *Service) repairIntrusionLegacyRejoined(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, control string) (intrusionRejoinStatus, error) {
	return s.repairIntrusionLegacyCoordinated(ctx, lock, g, raw, control)
}

func (s *Service) repairIntrusionLegacyRejoinedUsing(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, control string, manager intrusionRejoinManagerReader) (out intrusionRejoinStatus, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !core.ValidID(control) || control == g.ID || control == g.Attempt || manager == nil {
		return out, errors.New("恢复需要独立明确控制身份")
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	// A reused control is ALWAYS observe-only, including an empty original
	// directory or partial checkpoint/dispatch/result after process death.
	parent, e := s.intrusionRejoinRoot(g, false)
	if e == nil {
		defer parent.Close()
		if _, e = intrusionRejoinInventory(parent, control); e != nil {
			return out, e
		}
		child, _, openErr := intrusionBackendOpenPrivate(parent, control, false)
		if openErr == nil {
			defer child.Close()
			return readIntrusionRejoinStatus(child, g, raw, control)
		}
		if !errors.Is(openErr, os.ErrNotExist) {
			return out, openErr
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return out, e
	}
	if s.Config.SystemRoot != "/" {
		return out, errors.New("原生恢复仅允许真实系统根")
	}
	channel, err := openIntrusionNftCAS()
	if err != nil {
		return out, err
	}
	defer channel.Close()
	generation, err := channel.generation(ctx)
	if err != nil {
		return out, err
	}
	current, err := s.observeIntrusionRejoinCandidate(ctx, lock, g, raw, manager)
	if err != nil {
		return out, err
	}
	defer current.Close()
	for _, node := range current.Original.ResumeChain {
		if node.Intent.ControlID == control {
			return out, errors.New("不能把原移除控制改作新服务恢复")
		}
	}
	if current.Original.CurrentConfirmation != nil && current.Original.CurrentConfirmation.ControlID == control {
		return out, errors.New("不能复用原当前确认控制")
	}
	again, e := channel.generation(ctx)
	if e != nil || again != generation {
		return out, errors.New("成对恢复准入期间内核代次改变")
	}
	if parent == nil {
		parent, e = s.intrusionRejoinRoot(g, true)
		if e != nil {
			return out, e
		}
		defer parent.Close()
	}
	prior, e := intrusionRejoinInventory(parent, control)
	if e != nil {
		return out, e
	}
	if intrusionRejoinControlCount(prior) >= intrusionRejoinControlLimit {
		return out, errors.New("明确恢复控制容量已满，未清理历史")
	}
	child, created, e := intrusionBackendOpenPrivate(parent, control, true)
	if e != nil {
		return out, e
	}
	defer child.Close()
	if !created {
		return readIntrusionRejoinStatus(child, g, raw, control)
	}
	d := current.Original.Decision
	cp := intrusionRejoinCheckpoint{Format: 1, ID: g.ID, Attempt: g.Attempt, ControlID: control, Operation: current.Operation, GuardSHA256: hardeningJournalDigest(raw), DecisionSHA256: current.Original.DecisionSHA256, ArmSHA256: current.boundary.ArmSHA256, FenceSHA256: current.boundary.FenceSHA256, ObservationSHA256: current.boundary.ObservationSHA256, HandoffSHA256: current.boundary.ReceiptSHA256, OriginalResultState: current.Original.ResultState, OriginalResultSHA256: current.Original.ResultSHA256, Manager: current.Manager, Current: current.Current, Image: current.Image, Model: current.Model, OriginalPins: current.Pins, PriorPins: prior, NetNS: d.NetNS, Generation: generation, At: time.Now().UTC().Format(time.RFC3339Nano)}
	encoded, e := intrusionBackendGuardEncode(cp)
	if e != nil {
		return out, e
	}
	if _, e = intrusionRejoinCheckpointDecode(encoded, g, raw, control); e != nil {
		return out, e
	}
	if e = intrusionBackendExclusiveWrite(child, "checkpoint.json", encoded); e != nil {
		return out, e
	}
	saved, pin, e := intrusionRejoinRead(child, "checkpoint.json", "checkpoint", intrusionBackendGuardBytes)
	if e != nil || !pin.Exists || !bytes.Equal(saved, encoded) {
		return out, errors.New("原恢复checkpoint未完整排他读回")
	}
	requireCheckpoint := func() error {
		data, p, e := intrusionRejoinRead(child, "checkpoint.json", "checkpoint", intrusionBackendGuardBytes)
		if e != nil || p != pin || !bytes.Equal(data, saved) {
			return errors.New("本明确控制checkpoint身份或字节改变")
		}
		return nil
	}
	// A complete CURRENT re-observation, never historical ticket reconstruction.
	live, e := s.observeIntrusionBackend(ctx)
	if e != nil || !reflect.DeepEqual(live, cp.Current) {
		return out, errors.New("checkpoint发布后实际运行或当前票据改变")
	}
	if e = s.requireIntrusionRejoinControlCurrent(ctx, lock, g, raw, parent, cp, &current, manager); e != nil {
		return out, e
	}
	if e = requireCheckpoint(); e != nil {
		return out, e
	}
	check, e := channel.generation(ctx)
	if e != nil || check != generation {
		return out, errors.New("明确派发前原内核代次改变")
	}
	dispatch := intrusionRejoinDispatch{1, g.ID, g.Attempt, control, pin.SHA256, cp.Operation, generation, time.Now().UTC().Format(time.RFC3339Nano)}
	t0, _ := time.Parse(time.RFC3339Nano, cp.At)
	t1, _ := time.Parse(time.RFC3339Nano, dispatch.At)
	if t1.Before(t0) {
		return out, errors.New("恢复派发时钟顺序改变")
	}
	draw, e := intrusionBackendGuardEncode(dispatch)
	if e != nil {
		return out, e
	}
	// Intent is durable BEFORE native dispatch. Same-control re-entry never
	// sends another batch even if this record was created but write was lost.
	if e = intrusionBackendExclusiveWrite(child, "dispatch.json", draw); e != nil {
		return out, e
	}
	stored, dp, e := intrusionRejoinRead(child, "dispatch.json", "dispatch", 8192)
	if e != nil || !dp.Exists || !bytes.Equal(stored, draw) {
		return out, errors.New("明确派发记录未完整读回，保留未知，未发送")
	}
	requireDispatch := func() error {
		if e := requireCheckpoint(); e != nil {
			return e
		}
		data, p, e := intrusionRejoinRead(child, "dispatch.json", "dispatch", 8192)
		if e != nil || p != dp || !bytes.Equal(data, stored) {
			return errors.New("本明确控制派发身份或字节改变")
		}
		return nil
	}
	if e = s.requireIntrusionRejoinControlCurrent(ctx, lock, g, raw, parent, cp, &current, manager); e != nil {
		return out, e
	}
	if e = requireDispatch(); e != nil {
		return out, e
	}
	committed := generation
	if cp.Operation == "remove-exact-current-duplicates" {
		out.MutationSentThisCall = true
		committed, e = channel.deleteLegacyRules(ctx, generation, cp.Model.Removals)
		if e != nil {
			return out, intrusionNftCASFailure(e)
		}
	}
	before, e := s.observeIntrusionBackend(ctx)
	if e != nil || !reflect.DeepEqual(before, cp.Current) {
		return out, errors.New("恢复后完整运行或当前票据改变，结果未确认")
	}
	p, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if e != nil {
		return out, e
	}
	p.Observation = before
	p, e = intrusionBackendPlanDerive(p)
	if e != nil {
		return out, e
	}
	post, e := s.sampleIntrusionBackendKernelPair(ctx, p, before)
	if e != nil {
		return out, e
	}
	if post.IPv4.PolicySHA256 != cp.Model.IPv4.PolicySHA256 || post.IPv6.PolicySHA256 != cp.Model.IPv6.PolicySHA256 || post.RulesetSHA256 != cp.Model.RulesetSHA256 || post.DirectorySHA256 != cp.Model.DirectorySHA256 {
		return out, errors.New("恢复后完整图像与明确单一变更模型不符")
	}
	if e = s.requireIntrusionRejoinControlCurrent(ctx, lock, g, raw, parent, cp, &current, manager); e != nil {
		return out, e
	}
	if e = requireDispatch(); e != nil {
		return out, e
	}
	final, e := channel.generation(ctx)
	if e != nil || final != committed {
		return out, errors.New("恢复后校验期间内核代次改变，未确认")
	}
	result := intrusionRejoinResult{1, g.ID, g.Attempt, control, pin.SHA256, dp.SHA256, "current_legacy_unique_pending_original_recovery", committed, cp.Manager, cp.Operation == "remove-exact-current-duplicates", cp.OriginalResultState, cp.OriginalResultSHA256, post.RulesetSHA256, time.Now().UTC().Format(time.RFC3339Nano)}
	t2, _ := time.Parse(time.RFC3339Nano, result.At)
	if t2.Before(t1) {
		return out, errors.New("恢复结果时钟顺序改变")
	}
	rraw, e := intrusionBackendGuardEncode(result)
	if e != nil {
		return out, e
	}
	if e = intrusionBackendExclusiveWrite(child, "result.json", rraw); e != nil {
		return out, e
	}
	verified, e := readIntrusionRejoinStatus(child, g, raw, control)
	if e != nil || verified.Result == nil {
		return out, errors.New("当前唯一保护确认未完整读回，保留原记录")
	}
	verified.MutationSentThisCall = out.MutationSentThisCall
	return verified, nil
}
