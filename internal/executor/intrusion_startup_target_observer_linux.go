//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
)

// Route format 4 BEFORE cold-before-lease recovery. Once startup evidence
// exists, missing/unknown restart or loaded-target records must not fall
// through to legacy no-dispatch cleanup. True means protocol ownership,
// never migration completion. Normal format-4 qualification stays closed.
func (s *Service) recoverIntrusionStartupTarget(ctx context.Context, lock *os.File, arm intrusionBackendArm, guard []byte) (bool, error) {
	g := arm.Guard
	if g.Startup == nil || g.Startup.Format != 4 {
		return false, nil
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	canonical, err := intrusionBackendGuardEncode(g)
	if err != nil || !bytes.Equal(canonical, guard) || arm.ID != g.ID || arm.Attempt != g.Attempt || arm.GuardSHA256 != hardeningJournalDigest(guard) {
		return true, errors.New("目标阶段恢复缺同一原完整arm守卫")
	}
	if _, err = s.inspectIntrusionFactoryTransition(g, guard); err != nil {
		return true, errors.Join(errors.New("目标阶段恢复缺原工厂预留，未按缺失跳过"), err)
	}
	if s.intrusionStartupProtectedDispatchRecordsAbsent() {
		// Only positively absent closed inventory may select before-lease.
		return false, nil
	}
	boundary := &intrusionStartupProtectedRecoveryBoundary{s: s, lock: lock, arm: arm, raw: guard}
	if err = boundary.checkIdentity(ctx); err != nil {
		return true, err
	}
	beforeRestart, original, err := s.readIntrusionStartupBeforeRestart(lock, g, guard)
	if err != nil {
		return true, err
	}
	if beforeRestart {
		return true, s.recoverIntrusionStartupBeforeRestart(ctx, lock, arm, guard, original, boundary.checkIdentity)
	}
	return true, s.recoverIntrusionStartupLoadedTarget(ctx, lock, arm, guard, boundary.checkIdentity)
}

// Only the fixed fenced observer calls this in production. The package-only
// boundary permits private component checks, not Config/RPC fault injection.
// Unknown records retain protection; never restart or restore the old disk
// underneath a possibly running target process.
func (s *Service) recoverIntrusionStartupLoadedTarget(ctx context.Context, lock *os.File, arm intrusionBackendArm, guard []byte, boundary func(context.Context) error) error {
	g := arm.Guard
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil || boundary == nil {
		return errors.New("已加载目标恢复缺固定格式4和独立观察边界")
	}
	if err := boundary(ctx); err != nil {
		return err
	}
	control, err := s.openIntrusionStartupFileControl(lock, g, guard, false)
	if err != nil {
		return err
	}
	defer control.Close()
	definition, _, err := intrusionBackendOpenPrivate(control.root, intrusionStartupDefinitionDirectory, false)
	if err != nil {
		return errors.Join(errors.New("目标交接未取得原定义加载记录，保留原保护"), err)
	}
	defer definition.Close()
	handoff, _, err := intrusionBackendOpenPrivate(definition, intrusionStartupHandoffDirectory, false)
	if err != nil {
		return errors.Join(errors.New("目标交接未取得原交接记录，保留原保护"), err)
	}
	defer handoff.Close()
	queryLedger, err := control.readStartupTargetQueryLedger(definition, handoff)
	if err != nil {
		return errors.Join(errors.New("目标重启或接收结果未确认，未恢复配置或重发"), err)
	}
	records, err := control.confirmStartupTargetLoaded(ctx, definition, handoff, queryLedger)
	if err != nil {
		return errors.Join(errors.New("目标完整加载未确认，未按旧进程清理"), err)
	}
	// A read-only query prefix is not accepted by the mutating path. Reopen
	// the ordinary full ledger only AFTER the original loaded receipt exists.
	ledger, err := control.readStartupReplacementLedger(definition, handoff)
	if err != nil || !reflect.DeepEqual(ledger, queryLedger.ledger) {
		return errors.Join(errors.New("首次目标确认后原完整替换账簿改变"), err)
	}
	record, err := s.intrusionStartupProtectionRoot(g, false)
	if err != nil {
		return err
	}
	defer record.Close()
	model, err := readIntrusionStartupProtectedModel(record, g, guard)
	if err != nil {
		return err
	}
	if err = s.intrusionStartupProtectedCapture(g, model); err != nil {
		return err
	}
	native, _, err := intrusionBackendOpenPrivate(record, "native", false)
	if err != nil {
		return err
	}
	defer native.Close()
	check := func(ctx context.Context) error {
		if err := boundary(ctx); err != nil {
			return err
		}
		for _, root := range []*os.Root{control.root, definition, handoff} {
			if err := intrusionFileRootCurrent(root, root.Name()); err != nil {
				return err
			}
		}
		again, err := control.readStartupReplacementLedger(definition, handoff)
		if err != nil || !reflect.DeepEqual(again, ledger) {
			return errors.Join(errors.New("目标恢复期间原加载、交接或接收记录改变"), err)
		}
		fresh, err := s.readIntrusionStartupTargetConsumptionRecords(g, guard, ledger)
		if err != nil || !reflect.DeepEqual(fresh, records) {
			return errors.Join(errors.New("目标恢复期间原决定、消费或加载记录改变"), err)
		}
		if _, err = control.loadedTargetSteadyFileState(definition, native, model, ledger, records); err != nil {
			return err
		}
		return ctx.Err()
	}
	// Immutable custody qualifies before opening the mutation socket.
	if err = check(ctx); err != nil {
		return err
	}
	kernel, err := openIntrusionNftCAS()
	if err != nil {
		return err
	}
	defer kernel.Close()
	observe := func(ctx context.Context, allowAbsent bool) (intrusionStartupTargetCoverage, intrusionStartupProtectionOriginSnapshot, error) {
		return s.observeIntrusionStartupLoadedTargetCleanup(ctx, lock, kernel, record, native, g, guard, model, ledger, records, check, allowAbsent)
	}
	if err = kernel.recoverStartupLoadedTargetCleanup(ctx, native, model, ledger, records, observe); err != nil {
		return err
	}
	// Unknown historical ACK remains needs_attention. Never manufacture it or
	// publish restartable files merely because current absence is verified.
	_, ack, err := intrusionStartupReadRestartRecord(native, intrusionStartupProtectionCleanupReceiptLeaf, 8192)
	if err != nil {
		return err
	}
	if !ack.Exists {
		return check(ctx)
	}
	inspectHealth := func(ctx context.Context) (intrusionStartupLoadedTargetHealthSample, error) {
		return s.readIntrusionStartupLoadedTargetHealthSample(ctx, lock, native, g, guard, model, ledger, records, check, observe)
	}
	inspect := func(ctx context.Context) (intrusionStartupLoadedTargetView, error) {
		sample, err := inspectHealth(ctx)
		return sample.View, err
	}
	if err = control.finishLoadedTargetSteady(ctx, definition, native, model, ledger, records, inspect, s.intrusionStartupDefinitionReload); err != nil {
		return err
	}
	// Confirm current protection after the complete permanent definition, not
	// merely the historical reload result. This remains original-recipient
	// observation and never closes a guard or creates a legacy terminal.
	_, err = s.observeIntrusionStartupLoadedTargetHealthWithFactory(ctx, g, guard, ledger, records, inspectHealth)
	return err
}

// Shared fixed sample: original current runtime, original native ACK, actual
// coverage/absence, then the same runtime again. Never deletes or reloads.
func (s *Service) readIntrusionStartupLoadedTargetHealthSample(ctx context.Context, lock *os.File, native *os.Root,
	g intrusionBackendGuard, guard []byte, model intrusionStartupProtectionModel,
	ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords,
	check func(context.Context) error,
	observe func(context.Context, bool) (intrusionStartupTargetCoverage, intrusionStartupProtectionOriginSnapshot, error),
) (intrusionStartupLoadedTargetHealthSample, error) {
	if check == nil || observe == nil {
		return intrusionStartupLoadedTargetHealthSample{}, errors.New("目标完整健康缺固定只读边界")
	}
	var empty intrusionStartupLoadedTargetHealthSample
	if err := check(ctx); err != nil {
		return empty, err
	}
	first, err := s.readIntrusionStartupLoadedTargetView(ctx, lock, g, guard, ledger)
	if err != nil {
		return empty, err
	}
	if _, err = readIntrusionStartupLoadedTargetSteadyCleanup(native, model, ledger, records); err != nil {
		return empty, err
	}
	create, raw, err := readIntrusionStartupProtectionIntent(native, model)
	if err != nil {
		return empty, err
	}
	intent, _, err := readIntrusionStartupTargetCleanupIntent(native, create, raw, g, guard, ledger, records)
	if err != nil {
		return empty, err
	}
	coverage, origin, err := observe(ctx, true)
	if err != nil {
		return empty, err
	}
	if err = verifyIntrusionStartupTargetCleanupAbsence(g, intent, coverage, origin, true); err != nil {
		return empty, err
	}
	last, err := s.readIntrusionStartupLoadedTargetView(ctx, lock, g, guard, ledger)
	if err != nil || !reflect.DeepEqual(first, last) {
		return empty, errors.Join(errors.New("目标永久启动边界的原文件和服务观察改变"), err)
	}
	return intrusionStartupLoadedTargetHealthSample{last, coverage}, nil
}
