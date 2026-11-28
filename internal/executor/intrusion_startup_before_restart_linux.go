//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"reflect"
)

// Immutable publication custody before the stop/restart dispatch boundary.
// Restore intent/receipts may advance; original publications, handoff and
// target decision cannot. A present stop/claim/acceptance is NOT absence.
type intrusionStartupBeforeRestartRecords map[string]intrusionRejoinPin

func (s *Service) readIntrusionStartupBeforeRestart(lock *os.File, g intrusionBackendGuard, guard []byte) (bool, intrusionStartupBeforeRestartRecords, error) {
	pins := intrusionStartupBeforeRestartRecords{}
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil {
		return false, nil, errors.New("停止前恢复只属于原格式4")
	}
	if err := s.intrusionStartupNoBackendDispatch(lock, g, guard); err != nil {
		return false, nil, err
	}
	files, _, err := s.intrusionStartupFileRoot(g, false)
	if errors.Is(err, os.ErrNotExist) {
		return true, pins, nil // No startup-file publication; other roots qualify separately.
	}
	if err != nil {
		return false, nil, err
	}
	defer files.Close()
	directory := func(r *os.Root, label string) error {
		info, err := r.Stat(".")
		if err != nil {
			return err
		}
		pin, err := intrusionRejoinPinFor(label, info, nil)
		if err != nil {
			return err
		}
		// Recovery appends its own receipts; directory identity still must match.
		pin.Size, pin.Modified, pin.Changed = 0, 0, 0
		pins[label] = pin
		return intrusionFileRootCurrent(r, r.Name())
	}
	read := func(root *os.Root, label, leaf string, max int64) error {
		raw, pin, err := intrusionRejoinRead(root, leaf, label, max)
		if err != nil || pin.Exists && pin.Mode != 0600 {
			return errors.Join(errors.New("停止前原记录不安全"), err)
		}
		pins[label] = pin
		if label == intrusionStartupTargetDirectory+"/"+intrusionStartupTargetDecisionLeaf && pin.Exists {
			if _, err := intrusionStartupTargetDecisionDecode(raw, g, guard); err != nil {
				return err
			}
		}
		return nil
	}
	if err = directory(files, "files/"); err != nil {
		return false, nil, err
	}
	control, err := s.openIntrusionStartupFileControl(lock, g, guard, false)
	if err != nil {
		return false, nil, err
	}
	defer control.Close()
	left, le := files.Stat(".")
	right, re := control.root.Stat(".")
	if le != nil || re != nil || !os.SameFile(left, right) {
		return false, nil, errors.New("停止前文件控制在读取期间被替换")
	}
	finish := func() (bool, intrusionStartupBeforeRestartRecords, error) {
		if err := intrusionFileRootCurrent(files, files.Name()); err != nil {
			return false, nil, err
		}
		return true, pins, nil
	}
	for _, leaf := range []string{"spec.json", "launcher.intent.json", "launcher.receipt.json", "service-dropin.intent.json", "service-dropin.receipt.json"} {
		if err = read(files, "files/"+leaf, leaf, intrusionBackendGuardBytes); err != nil {
			return false, nil, err
		}
	}
	definition, _, err := intrusionBackendOpenPrivate(files, intrusionStartupDefinitionDirectory, false)
	if errors.Is(err, os.ErrNotExist) {
		return finish()
	}
	if err != nil {
		return false, nil, err
	}
	defer definition.Close()
	if err = directory(definition, "definition/"); err != nil {
		return false, nil, err
	}
	// Presence selects replacement-aware handling even if bytes are partial.
	for _, leaf := range []string{intrusionStartupStopLeaf, intrusionStartupRestartAckLeaf} {
		if _, err := definition.Lstat(leaf); err == nil {
			return false, pins, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, nil, err
		}
	}
	for _, item := range []struct {
		name               string
		critical, original []string
	}{
		{intrusionStartupHandoffDirectory, []string{intrusionStartupRestartLeaf, intrusionStartupClaimLeaf}, []string{"intent.json", "capsule.json"}},
		{intrusionStartupTargetDirectory, []string{intrusionStartupTargetAcceptedLeaf, intrusionStartupTargetLoadedLeaf}, []string{intrusionStartupTargetDecisionLeaf}},
	} {
		child, _, err := intrusionBackendOpenPrivate(definition, item.name, false)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, nil, err
		}
		err = directory(child, item.name+"/")
		if err != nil {
			child.Close()
			return false, nil, err
		}
		for _, leaf := range item.critical {
			if _, err := child.Lstat(leaf); err == nil {
				child.Close()
				return false, pins, nil
			} else if !errors.Is(err, os.ErrNotExist) {
				child.Close()
				return false, nil, err
			}
		}
		for _, leaf := range item.original {
			if err = read(child, item.name+"/"+leaf, leaf, intrusionStartupHandoffLimit); err != nil {
				child.Close()
				return false, nil, err
			}
		}
		if err = intrusionFileRootCurrent(child, child.Name()); err != nil {
			child.Close()
			return false, nil, err
		}
		child.Close()
	}
	// Closed inventories and load/restore binding are validated only after
	// positively excluding every stop/restart/claim/acceptance record.
	if _, err = control.readDefinition(definition); err != nil {
		return false, nil, err
	}
	for _, leaf := range []string{"load.intent.json", "load.ack.json", "load.observed.json"} {
		if err = read(definition, "definition/"+leaf, leaf, 24<<10); err != nil {
			return false, nil, err
		}
	}
	if err = intrusionFileRootCurrent(definition, definition.Name()); err != nil {
		return false, nil, err
	}
	return finish()
}

func (s *Service) recoverIntrusionStartupBeforeRestart(ctx context.Context, lock *os.File, arm intrusionBackendArm, guard []byte, original intrusionStartupBeforeRestartRecords, boundary func(context.Context) error) error {
	g := arm.Guard
	if boundary == nil || original == nil {
		return errors.New("停止前恢复缺原闭合记录或独立观察边界")
	}
	if err := boundary(ctx); err != nil {
		return err
	}
	owner, err := s.intrusionStartupDefinitionOwner(ctx)
	if err != nil {
		return err
	}
	check := func(ctx context.Context) error {
		if err := boundary(ctx); err != nil {
			return err
		}
		before, pins, err := s.readIntrusionStartupBeforeRestart(lock, g, guard)
		if err != nil || !before || !reflect.DeepEqual(pins, original) {
			return errors.Join(errors.New("停止前恢复原发布/交接/决定已变或已有停止派发"), err)
		}
		if err = s.intrusionStartupDefinitionIdle(ctx, owner); err != nil {
			return err
		}
		_, err = s.readIntrusionStartupDefinitionRuntime(ctx, g) // Requires ORIGINAL PID/start/invocation/exec.
		return err
	}
	if err = check(ctx); err != nil {
		return err
	}
	status, err := s.inspectIntrusionFactoryTransition(g, guard)
	if err != nil {
		return err
	}
	// When restore has begun, never re-enter target-disk cleanup. Its own
	// persistent transition resumes only after proving retraction again.
	if status.ObserverArmSHA256 == "" && status.RecoveryJobID == "" {
		restored, err := s.restoreIntrusionStartupDefinition(ctx, lock, arm, guard)
		if err != nil {
			return err
		}
		if err = check(ctx); err != nil {
			return err
		}
		if err = s.recoverIntrusionStartupProtectionAdmitted(ctx, lock, arm, guard, restored, check); err != nil {
			return err
		}
		if err = check(ctx); err != nil {
			return err
		}
		if restored == "" {
			if _, err = s.retractIntrusionStartupFiles(ctx, lock, g, guard); err != nil {
				return err
			}
		}
	}
	return s.restoreIntrusionColdFactoryAdmittedAt(ctx, lock, arm, guard, check, func(ctx context.Context) error {
		if err := check(ctx); err != nil {
			return err
		}
		// This fixed admission is stronger than merely seeing old bytes:
		// exact stock startup image, closed original capture, original native
		// absence and original manager idle surround every factory boundary.
		if err := s.intrusionStartupRequireBefore(ctx, g); err != nil {
			return err
		}
		if _, err := s.validateIntrusionStartupGateRetractionRecords(g); err != nil {
			return err
		}
		return s.intrusionStartupProtectionFileRetractionAdmission(ctx, g)
	})
}
