//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"
)

func intrusionColdFactoryRestoreStage(g intrusionBackendGuard) string {
	return ".panel-factory-observer-" + g.ID + "-" + g.Attempt + ".tmp"
}

func (s *Service) readIntrusionColdFactoryPin() (intrusionRejoinPin, error) {
	return s.readIntrusionFactoryFilePin("cold-restored-factory")
}

func (s *Service) readIntrusionFactoryFilePin(label string) (intrusionRejoinPin, error) {
	dir := s.systemPath("/etc/fail2ban/jail.d")
	if err := s.wafOwnedDirectory(dir, false); err != nil {
		return intrusionRejoinPin{}, err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return intrusionRejoinPin{}, err
	}
	defer r.Close()
	entry, data, err := intrusionConfigurationReadFileData(r, intrusionFactoryBaseName)
	if err != nil {
		return intrusionRejoinPin{}, err
	}
	info, err := r.Lstat(intrusionFactoryBaseName)
	if err != nil {
		return intrusionRejoinPin{}, err
	}
	pin, err := intrusionStartupPin(label, info, hardeningJournalDigest(data))
	if err != nil {
		return pin, err
	}
	if pin.Device != entry.Device || pin.Inode != entry.Inode || pin.Mode != entry.Mode || pin.UID != entry.UID || pin.GID != entry.GID || pin.Size != entry.Size || pin.Modified != entry.ModifiedNS || pin.Changed != entry.ChangedNS || pin.SHA256 != entry.SHA256 {
		return pin, errors.New("冷恢复配置完整读取期间命名身份改变")
	}
	return pin, intrusionFileRootCurrent(r, dir)
}

// Reserve the exact original plan BEFORE arming the format-4 observer, so its
// fixed ReadWritePaths exists even if the producer dies before any file write.
// This saves metadata only. It does not publish a guard, arm a timer or mutate
// fail2ban configuration. Partial/existing reservations are never rebuilt.
func (s *Service) reserveIntrusionColdFactory(g intrusionBackendGuard, guard []byte) error {
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil {
		return errors.New("冷配置预留只属于原格式4守卫")
	}
	_, expected, err := intrusionFactoryTransitionDerive(g, guard)
	if err != nil {
		return err
	}
	_, prepared, err := s.intrusionBackendPlanRead(g.ID)
	if err != nil || !bytes.Equal(prepared, g.Preparation) {
		return errors.New("冷配置预留缺同一原准备")
	}
	root, created, err := s.intrusionFactoryTransitionRoot(g, true)
	if err != nil {
		return err
	}
	defer root.Close()
	if !created {
		return errors.New("冷配置已预留或部分写入，未重建")
	}
	return intrusionBackendExclusiveWrite(root, "plan.json", expected)
}

func intrusionColdFactoryReservation(root *os.Root, g intrusionBackendGuard, guard []byte) error {
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil {
		return errors.New("旧格式不复用冷配置预留")
	}
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	names, err := f.Readdirnames(2)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(names) != 1 || names[0] != "plan.json" {
		return errors.New("原冷配置预留已派发、部分写入或含未知记录")
	}
	_, expected, err := intrusionFactoryTransitionDerive(g, guard)
	if err != nil {
		return err
	}
	var plan intrusionFactoryTransitionPlan
	raw, err := intrusionFactoryRecord(root, "plan.json", &plan)
	if err != nil || !bytes.Equal(expected, raw) {
		return errors.New("冷配置预留不是同一完整原图像")
	}
	return nil
}

func (s *Service) readIntrusionFactoryColdStage(g intrusionBackendGuard, guard []byte, leaf string) (*intrusionFactoryStageBinding, error) {
	plan, _, err := intrusionFactoryTransitionDerive(g, guard)
	if err != nil {
		return nil, err
	}
	status, err := s.inspectIntrusionFactoryTransition(g, guard)
	if err != nil {
		return nil, err
	}
	want := plan.Target
	forward := leaf == ".panel-factory-"+g.ID+"-"+g.Attempt+".tmp"
	if forward {
		if !status.ForwardIntent || status.ForwardObserved || status.State != "before" || status.RecoveryJobID != "" || status.ObserverArmSHA256 != "" {
			return nil, errors.New("冷目标暂存缺原首次派发意图")
		}
	} else {
		if leaf != intrusionColdFactoryRestoreStage(g) || status.ObserverArmSHA256 == "" || status.RecoveryObserved || status.State != "target" || !status.ForwardIntent {
			return nil, errors.New("冷恢复暂存缺原观察器及原完整目标图像")
		}
		want = plan.Before
	}
	dir := s.systemPath("/etc/fail2ban/jail.d")
	if err = s.wafOwnedDirectory(dir, false); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	entry, data, err := intrusionConfigurationReadFileData(root, leaf)
	if err != nil || entry.Kind != "file" || entry.Mode != want.Mode || entry.UID != want.Owner.UID || entry.GID != want.Owner.GID || entry.Size != int64(len(want.Data)) || !bytes.Equal(data, want.Data) {
		return nil, errors.New("冷配置暂存身份或完整图像改变")
	}
	if err = intrusionFileRootCurrent(root, dir); err != nil {
		return nil, err
	}
	return &intrusionFactoryStageBinding{leaf: leaf, entry: entry}, nil
}

func (s *Service) intrusionColdFactoryBeforeLease(lock *os.File, g intrusionBackendGuard, guard []byte) error {
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil {
		return errors.New("冷配置只允许原格式4交接前阶段")
	}
	if err := s.intrusionStartupNoBackendDispatch(lock, g, guard); err != nil {
		return err
	}
	if !s.intrusionStartupProtectedDispatchRecordsAbsent() {
		return errors.New("原活协调、内核保护或启动发布已存在，不能按交接前恢复配置")
	}
	return nil
}

// One disk-only forward dispatch while the ORIGINAL legacy process and both
// legacy kernel scopes remain fully protective. Not the hot-retired segment.
func (s *Service) persistIntrusionColdTargetFactory(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte) error {
	if err := intrusionStartupProtectedNamespace(g); err != nil {
		return err
	}
	return s.persistIntrusionColdTargetFactoryAt(ctx, lock, g, guard)
}

// Same bounded component for private filesystem/command-adapter tests. The
// production entry additionally requires the actual original host namespace.
func (s *Service) persistIntrusionColdTargetFactoryAt(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := s.intrusionColdFactoryBeforeLease(lock, g, guard); err != nil {
		return err
	}
	arm, err := s.intrusionBackendObserverArmRead(g.ID, g.Attempt)
	if err != nil || arm.GuardSHA256 != hardeningJournalDigest(guard) {
		return errors.New("冷配置发布缺原独立观察arm")
	}
	var timing *intrusionLiveBanWire
	return s.transitionIntrusionFactory(ctx, lock, g, guard, "", func(ctx context.Context, state, stage string) error {
		if err := s.intrusionColdFactoryBeforeLease(lock, g, guard); err != nil {
			return err
		}
		if err := s.intrusionBackendObserverDispatchAdmission(g, guard); err != nil {
			return err
		}
		if err := s.intrusionBackendObserverWaiting(ctx, arm); err != nil {
			return err
		}
		phase := "cold-before"
		if state == "target" {
			phase = "cold-target"
		} else if state != "before" {
			return errors.New("冷目标发布不是完整原图像或目标图像")
		}
		return s.checkIntrusionColdFactoryPhase(ctx, lock, g, guard, phase, stage, &timing)
	})
}

func (s *Service) checkIntrusionColdFactoryPhase(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, phase, stage string, timing **intrusionLiveBanWire) error {
	v, err := s.readIntrusionBackendPhaseWithFactoryStage(ctx, lock, g, guard, phase, stage)
	if err != nil {
		return err
	}
	if *timing == nil {
		copy := v.Live.Timing
		copy.Bans = slices.Clone(copy.Bans)
		*timing = &copy
	} else if !reflect.DeepEqual(**timing, v.Live.Timing) {
		return errors.New("冷配置多次边界间原封禁票据或精确期限改变")
	}
	return nil
}

// Called by the fixed fenced observer BEFORE any active lease/file/native
// handoff exists. A later stage must use its own target/replacement recovery.
func (s *Service) recoverIntrusionColdFactoryBeforeLease(ctx context.Context, lock *os.File, arm intrusionBackendArm, guard []byte) error {
	if arm.Guard.Startup == nil || arm.Guard.Startup.Format != 4 {
		return nil
	}
	// Format 4 reserved its exact factory plan BEFORE arming. A missing state
	// parent, base, attempt or plan is lost evidence, never "not dispatched".
	if _, err := s.inspectIntrusionFactoryTransition(arm.Guard, guard); err != nil {
		return errors.Join(errors.New("格式4原工厂预留缺失或未知，未跳过恢复"), err)
	}
	boundary := &intrusionStartupProtectedRecoveryBoundary{s: s, lock: lock, arm: arm, raw: guard}
	return s.restoreIntrusionColdFactoryAt(ctx, lock, arm, guard, boundary.checkIdentity)
}

// Package-only unit validation permits isolated tests with constructed unit
// properties. The only production caller above binds the real observer unit,
// original fence, program, host namespace and deadline; no Config/RPC switch.
func (s *Service) restoreIntrusionColdFactoryAt(ctx context.Context, lock *os.File, arm intrusionBackendArm, guard []byte, validateObserver func(context.Context) error) error {
	return s.restoreIntrusionColdFactoryAdmittedAt(ctx, lock, arm, guard, validateObserver, func(context.Context) error {
		return s.intrusionColdFactoryBeforeLease(lock, arm.Guard, guard)
	})
}

// Both callers are fixed package-only recovery controllers. The new caller
// proves startup retraction/native absence and no restart before restoring;
// the original caller retains its strictly empty before-lease admission.
func (s *Service) restoreIntrusionColdFactoryAdmittedAt(ctx context.Context, lock *os.File, arm intrusionBackendArm, guard []byte, validateObserver, admit func(context.Context) error) error {
	if validateObserver == nil || admit == nil {
		return errors.New("冷配置回退缺原独立观察身份")
	}
	g := arm.Guard
	stored, err := s.intrusionBackendObserverArmRead(g.ID, g.Attempt)
	if err != nil || !reflect.DeepEqual(stored, arm) || arm.GuardSHA256 != hardeningJournalDigest(guard) {
		return errors.New("冷配置回退不是原完整arm")
	}
	root, _, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, false)
	if err != nil {
		return err
	}
	defer root.Close()
	fence, err := intrusionBackendObserverRead(root, "fence.json")
	if err != nil {
		return err
	}
	if _, err = intrusionBackendObserverRecordDecode(fence, arm, "fenced"); err != nil {
		return err
	}
	armRaw, err := intrusionBackendArmEncode(arm)
	if err != nil {
		return err
	}
	ctx = context.WithValue(ctx, intrusionJobContextKey{}, g.ID)
	var timing *intrusionLiveBanWire
	var unchangedBefore *intrusionRejoinPin
	firstBoundary := true
	return s.transitionIntrusionFactoryOwned(ctx, lock, g, guard, "", hardeningJournalDigest(armRaw), func(ctx context.Context, state, stage string) error {
		if err := validateObserver(ctx); err != nil {
			return err
		}
		if err := admit(ctx); err != nil {
			return err
		}
		phase := "cold-restored"
		if firstBoundary && state == "before" {
			status, e := s.inspectIntrusionFactoryTransition(g, guard)
			if e != nil {
				return e
			}
			if status.ObserverArmSHA256 == "" && status.RecoveryJobID == "" && !status.RecoveryObserved {
				phase = "cold-before"
				pin, e := s.readIntrusionColdFactoryPin()
				if e != nil {
					return e
				}
				unchangedBefore = &pin
			}
		}
		firstBoundary = false
		if unchangedBefore != nil {
			pin, e := s.readIntrusionColdFactoryPin()
			if e != nil || pin != *unchangedBefore {
				return errors.New("未写原文件的早期恢复期间原inode改变")
			}
		}
		if state == "target" {
			phase = "cold-target"
		} else if state != "before" {
			return errors.New("冷恢复拒绝覆盖管理员第三种文件图像")
		}
		if state == "before" && stage == "" {
			owned, e := s.readIntrusionColdUnpublishedStage(g, guard)
			if e != nil {
				return e
			}
			stage = owned
		}
		if phase == "cold-before" && stage != "" {
			// A fenced recovery can read the original unpublished stage even
			// after its own restore intent exists; it never resumes the writer.
			phase = "cold-restored"
			// Still require exact original BEFORE inode for this no-write case.
			p, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
			if e != nil {
				return e
			}
			actual, e := s.readIntrusionConfigurationTree(ctx)
			if e != nil {
				return e
			}
			bound, e := s.readIntrusionFactoryRecoveredStage(g, guard, stage)
			if e != nil {
				return e
			}
			actual, e = bound.project(actual)
			if e != nil {
				return e
			}
			if !reflect.DeepEqual(actual, p.Observation.Configuration) {
				return errors.New("未发布暂存恢复的完整原配置身份改变")
			}
		}
		return s.checkIntrusionColdFactoryPhase(ctx, lock, g, guard, phase, stage, &timing)
	})
}

func (s *Service) intrusionColdFactoryObserverPaths(g intrusionBackendGuard) ([]string, error) {
	if g.Startup == nil || g.Startup.Format != 4 {
		return nil, nil
	}
	parent, err := s.intrusionFactoryStateParent()
	if err != nil {
		return nil, err
	}
	parent.Close()
	paths := []string{filepath.Join(s.Config.StateDir, intrusionFactoryTransitionDirectory), s.systemPath("/etc/fail2ban/jail.d")}
	for i, path := range paths {
		root, err := intrusionBackendProgramParent(path)
		if err != nil {
			return nil, err
		}
		info, err := root.Stat(".")
		root.Close()
		if err != nil || i == 0 && !hardeningJournalDirectoryInfo(info) {
			return nil, errors.New("冷配置观察器固定可写目录缺安全原预留")
		}
	}
	return paths, nil
}
