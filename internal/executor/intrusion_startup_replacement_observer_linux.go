//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
)

func (s *Service) recoverIntrusionStartupReplacement(ctx context.Context, lock *os.File, arm intrusionBackendArm, guard []byte) (bool, error) {
	g := arm.Guard
	if g.Startup == nil || g.Startup.Format != 3 {
		return false, nil
	}
	files, _, err := s.intrusionStartupFileRoot(g, false)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer files.Close()
	definition, _, err := intrusionBackendOpenPrivate(files, intrusionStartupDefinitionDirectory, false)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer definition.Close()
	handoff, _, err := intrusionBackendOpenPrivate(definition, intrusionStartupHandoffDirectory, false)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer handoff.Close()
	if _, err = handoff.Lstat(intrusionStartupRestartLeaf); errors.Is(err, os.ErrNotExist) {
		return false, nil // Ordinary pre-dispatch recovery verifies closed inventory.
	} else if err != nil {
		return true, err
	}
	boundary := &intrusionStartupProtectedRecoveryBoundary{s: s, lock: lock, arm: arm, raw: guard}
	if err = boundary.checkIdentity(ctx); err != nil {
		return true, err
	}
	control, err := s.openIntrusionStartupFileControl(lock, g, guard, false)
	if err != nil {
		return true, err
	}
	defer control.Close()
	ledger, err := control.readStartupReplacementLedger(definition, handoff)
	if err != nil {
		return true, err
	}
	record, err := s.intrusionStartupProtectionRoot(g, false)
	if err != nil {
		return true, err
	}
	defer record.Close()
	model, err := readIntrusionStartupProtectedModel(record, g, guard)
	if err != nil {
		return true, err
	}
	if err = s.intrusionStartupProtectedCapture(g, model); err != nil {
		return true, err
	}
	native, _, err := intrusionBackendOpenPrivate(record, "native", false)
	if err != nil {
		return true, err
	}
	defer native.Close()
	plan, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return true, err
	}
	kernel, err := openIntrusionNftCAS()
	if err != nil {
		return true, err
	}
	defer kernel.Close()
	type replacementView struct {
		definition intrusionStartupDefinitionView
		files      intrusionRejoinPin
		position   int
	}
	inspect := func(ctx context.Context) (view replacementView, err error) {
		if err := boundary.checkIdentity(ctx); err != nil {
			return view, err
		}
		again, err := readIntrusionStartupRestartLedger(definition, handoff, ledger.Scope, ledger.CapsulePin.SHA256, ledger.Restart.ManagerOwner)
		if err != nil || !reflect.DeepEqual(again, ledger) {
			return view, errors.Join(errors.New("原替换意图、接收或启动凭据已变"), err)
		}
		_, current, err := intrusionStartupReadRestartRecord(definition, intrusionStartupSteadyLeaf, 8192)
		if err != nil {
			return view, err
		}
		var load intrusionStartupSteadyLoadRecords
		if current.Exists {
			_, cleanup, err := intrusionStartupReadRestartRecord(native, intrusionStartupProtectionCleanupReceiptLeaf, 8192)
			if err != nil || !cleanup.Exists {
				return view, errors.Join(errors.New("持久启动缺原接替清理回执"), err)
			}
			view.position, view.files, err = control.steadyFilePosition(definition, ledger, cleanup)
			if err != nil || view.files != current {
				return view, errors.Join(errors.New("持久启动原文件交换意图改变"), err)
			}
			load, err = readIntrusionStartupSteadyLoad(definition, view.files, g.Startup, ledger)
			if err != nil || load.pin.Exists && view.position != len(intrusionStartupSteadyNames) {
				return view, errors.Join(errors.New("持久启动加载早于完整文件交换"), err)
			}
		} else if _, err = control.projectionForPublication(); err != nil {
			return view, err
		}
		view.definition, err = s.readIntrusionStartupReplacementRuntime(ctx, g, ledger, view.position == len(intrusionStartupSteadyNames))
		if err != nil {
			return view, err
		}
		if view.definition.Kind == "steady" && !load.pin.Exists ||
			load.observed.Exists && view.definition.Kind != "steady" {
			return view, errors.New("持久启动当前定义与原加载记录不符")
		}
		return view, nil
	}
	var last replacementView
	check := func(ctx context.Context) (err error) {
		last, err = inspect(ctx)
		return err
	}
	observe := func(ctx context.Context, allowAbsent bool) (intrusionStartupReplacementKernel, intrusionStartupProtectionOriginSnapshot, error) {
		return s.observeIntrusionStartupReplacementProtection(ctx, kernel, record, native, ledger, model, plan.TargetPolicy.Table, check, allowAbsent)
	}
	if err = kernel.recoverStartupReplacementCleanup(ctx, native, model, ledger, observe); err != nil {
		return true, err
	}
	if err = control.publishSteadyFiles(ctx, definition, native, model, ledger, check); err != nil {
		return true, err
	}
	view := last
	if view.position != len(intrusionStartupSteadyNames) {
		return true, errors.New("持久启动文件尚未完成交换")
	}
	current := func(ctx context.Context) (intrusionStartupDefinitionView, error) {
		again, err := inspect(ctx)
		if err != nil || again.position != view.position || again.files != view.files {
			return intrusionStartupDefinitionView{}, errors.Join(errors.New("持久启动加载前后文件身份改变"), err)
		}
		return again.definition, nil
	}
	return true, loadIntrusionStartupSteadyDefinition(ctx, definition, view.files, g.Startup, ledger, current, s.intrusionStartupDefinitionReload)
}

func (c *intrusionStartupFileControl) readStartupReplacementLedger(definition, handoff *os.Root) (intrusionStartupRestartLedger, error) {
	return c.readStartupReplacementLedgerForPurpose(definition, handoff, false)
}

func (c *intrusionStartupFileControl) readStartupReplacementLedgerForPurpose(definition, handoff *os.Root, targetQuery bool) (intrusionStartupRestartLedger, error) {
	var empty intrusionStartupRestartLedger
	capsule, capsulePin, err := intrusionStartupReadRestartRecord(handoff, "capsule.json", intrusionStartupHandoffLimit)
	if err != nil {
		return empty, err
	}
	bound, err := intrusionStartupReadHandoffCapsule(capsule, c.g, c.guard)
	if err != nil {
		return empty, err
	}
	load, loadPin, err := intrusionStartupReadRestartRecord(definition, "load.intent.json", 24<<10)
	var loaded intrusionStartupDefinitionIntent
	if err != nil || !loadPin.Exists || decodeIntrusionV2JSON(load, &loaded) != nil {
		return empty, errors.New("原替换缺定义加载意图")
	}
	ledger, err := readIntrusionStartupRestartLedger(definition, handoff, bound.Scope, capsulePin.SHA256, loaded.Owner)
	if err != nil || !ledger.ClaimPin.Exists {
		return empty, errors.Join(errors.New("原替换结果仍未确认，保留原临时规则与启动定义"), err)
	}
	records, err := c.readDefinitionForPurpose(definition, &ledger, targetQuery)
	if err != nil || !records.LoadAck || !records.LoadSeen || records.RestoreRaw != nil || !bytes.Equal(records.LoadRaw, load) {
		return empty, errors.Join(errors.New("原替换缺已观察的加载结果或已进入其他恢复阶段"), err)
	}
	return ledger, nil
}
