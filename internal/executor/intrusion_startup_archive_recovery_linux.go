//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
)

type intrusionStartupArchivedReplacement struct {
	ledger intrusionStartupRestartLedger
	model  intrusionStartupProtectionModel
	native *os.Root
}

// The explicit recovery path may retain the original completed startup
// records after the original recipient has exited. This archive carries
// historical evidence only. The original fence, pending guard and all
// runtime records remain in place until a separate current-health closure.
func (s *Service) withIntrusionStartupReplacementArchive(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, observe func(intrusionStartupArchivedReplacement) error) (*intrusionStartupVerifiedArchive, error) {
	return s.checkIntrusionStartupReplacementArchive(ctx, lock, g, guard, true, observe)
}

func (s *Service) checkIntrusionStartupReplacementArchive(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, publish bool, observe func(intrusionStartupArchivedReplacement) error) (*intrusionStartupVerifiedArchive, error) {
	if g.Startup == nil || g.Startup.Format != 3 || g.Protection == nil {
		return nil, nil
	}
	boundary := func() error {
		if publish {
			return s.intrusionStartupNoBackendDispatch(lock, g, guard)
		}
		if lock == nil {
			return errors.New("启动恢复预检缺原共享观察锁")
		}
		if err := s.intrusionObservationLockCurrent(lock); err != nil {
			return err
		}
		if err := s.intrusionBackendGuardPreparedCurrent(g); err != nil {
			return err
		}
		current, err := s.intrusionBackendGuardRawPending()
		if err != nil || !bytes.Equal(current, guard) {
			return errors.Join(errors.New("启动恢复预检原守卫改变"), err)
		}
		return s.intrusionStartupBackendDispatchAbsent(g, guard)
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	retired, err := intrusionStartupRetirementRoot(root, g, false)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	roots, moved := [3]*os.Root{root, root, root}, 0
	var intent intrusionStartupRetirementIntent
	var resuming bool
	if retired != nil {
		defer retired.Close()
		intent, resuming, err = readIntrusionStartupRetirementIntent(retired, g, guard)
		if err != nil {
			return nil, err
		}
		if resuming {
			roots, moved, err = intrusionStartupRetirementLocations(root, retired)
			if err != nil {
				return nil, err
			}
		}
	}
	openFiles := func() (*os.Root, bool, error) {
		if !resuming {
			return s.intrusionStartupFileRoot(g, false)
		}
		files, err := openIntrusionStartupLedger(roots[0], intrusionStartupFileDirectory, g)
		return files, false, err
	}
	files, _, err := openFiles()
	if errors.Is(err, os.ErrNotExist) && !resuming {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer files.Close()
	definition, _, err := intrusionBackendOpenPrivate(files, intrusionStartupDefinitionDirectory, false)
	if errors.Is(err, os.ErrNotExist) && !resuming {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer definition.Close()
	_, observed, err := intrusionStartupReadRestartRecord(definition, intrusionStartupSteadyLoadObservedLeaf, 24<<10)
	if err != nil || !observed.Exists {
		if resuming {
			return nil, errors.Join(errors.New("启动退役缺原永久定义观察"), err)
		}
		return nil, err
	}

	if err = boundary(); err != nil {
		return nil, err
	}
	observer, _, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, false)
	if err != nil {
		return nil, err
	}
	defer observer.Close()
	armRaw, err := intrusionBackendObserverRead(observer, "arm.json")
	if err != nil {
		return nil, err
	}
	arm, err := intrusionBackendArmDecode(armRaw)
	if err != nil || arm.GuardSHA256 != hardeningJournalDigest(guard) {
		return nil, errors.Join(errors.New("启动归档缺同一原观察器"), err)
	}
	fence, err := intrusionBackendObserverRead(observer, "fence.json")
	if err != nil {
		return nil, err
	}
	if _, err = intrusionBackendObserverRecordDecode(fence, arm, "fenced"); err != nil {
		return nil, err
	}
	observation, err := intrusionBackendObserverRead(observer, "observation.json")
	if err != nil {
		return nil, err
	}
	if _, err = intrusionBackendObserverRecordDecode(observation, arm, "needs_attention"); err != nil {
		return nil, err
	}

	handoff, _, err := intrusionBackendOpenPrivate(definition, intrusionStartupHandoffDirectory, false)
	if err != nil {
		return nil, err
	}
	defer handoff.Close()
	var control *intrusionStartupFileControl
	if publish {
		control, err = s.openIntrusionStartupFileControlWithRoot(lock, g, guard, openFiles)
	} else {
		// The shared-lock boundary above verified the guard. This opener
		// never creates a control or provides it with a write lock.
		control, err = s.loadIntrusionStartupFileControl(nil, g, guard, openFiles)
	}
	if err != nil {
		return nil, err
	}
	defer control.Close()
	ledger, err := control.readStartupReplacementLedger(definition, handoff)
	if err != nil {
		return nil, err
	}
	record, err := openIntrusionStartupLedger(roots[1], intrusionStartupProtectionDirectory, g)
	if err != nil {
		return nil, err
	}
	defer record.Close()
	model, err := readIntrusionStartupProtectedModel(record, g, guard)
	if err != nil {
		return nil, err
	}
	capture, err := openIntrusionStartupLedger(roots[2], intrusionStartupGateDirectory, g)
	if err != nil {
		return nil, err
	}
	defer capture.Close()
	capturePath := filepath.Join(s.Config.SecurityDir, intrusionStartupGateDirectory, intrusionBackendOperationName(g), g.Protection.Control)
	if err = s.validateIntrusionStartupProtectedCapture(capture, capturePath, g, model); err != nil {
		return nil, err
	}
	native, _, err := intrusionBackendOpenPrivate(record, "native", false)
	if err != nil {
		return nil, err
	}
	defer native.Close()
	cleanup, err := intrusionStartupSteadyCleanupPin(native, model, ledger)
	if err != nil {
		return nil, err
	}
	position, steady, err := control.steadyFilePosition(definition, ledger, cleanup)
	if err != nil || position != len(intrusionStartupSteadyNames) {
		return nil, errors.Join(errors.New("启动归档缺完整永久文件"), err)
	}
	load, err := readIntrusionStartupSteadyLoad(definition, steady, g.Startup, ledger)
	if err != nil || load.observed != observed {
		return nil, errors.Join(errors.New("启动归档缺同一原永久定义观察"), err)
	}

	witnesses := map[string][]byte{"arm.json": armRaw, "fence.json": fence, "observation.json": observation}
	name := intrusionBackendOperationName(g) + ".json"
	archive, _, err := intrusionBackendOpenPrivate(root, intrusionStartupArchiveDirectory, publish && !resuming)
	if err != nil && (publish || resuming || !errors.Is(err, os.ErrNotExist)) {
		return nil, err
	}
	if archive != nil {
		defer archive.Close()
	}
	var raw []byte
	var saved intrusionRejoinPin
	if resuming {
		raw, saved, err = intrusionRejoinRead(archive, name, name, intrusionStartupArchiveBytes)
		if err != nil || !saved.Exists || saved != intent.Archive {
			return nil, errors.Join(errors.New("启动退役未匹配原已发布归档"), err)
		}
	} else {
		raw, err = intrusionStartupArchiveImage(ctx, root, g, guard, witnesses)
		if err != nil {
			return nil, err
		}
		if !publish && archive != nil {
			stored, pin, e := intrusionRejoinRead(archive, name, name, intrusionStartupArchiveBytes)
			if e != nil || pin.Exists && (pin.Mode != 0600 || !bytes.Equal(stored, raw)) {
				return nil, errors.Join(errors.New("启动恢复预检发现不一致的已发布归档"), e)
			}
			saved = pin
			if !saved.Exists {
				if err = intrusionStartupArchiveBudget(archive, int64(len(raw))); err != nil {
					return nil, err
				}
			}
		}
	}
	var image intrusionStartupArchive
	if !intrusionStartupRestartCanonical(raw, &image) || image.Format != 1 ||
		image.ID != g.ID || image.Attempt != g.Attempt || image.Control != g.Protection.Control ||
		image.GuardSHA256 != hardeningJournalDigest(guard) || len(image.ObserverSHA256) != len(witnesses) {
		return nil, errors.New("启动归档不属于原控制及守卫")
	}
	for name, evidence := range witnesses {
		if image.ObserverSHA256[name] != hardeningJournalDigest(evidence) {
			return nil, errors.New("启动归档不属于原独立观察")
		}
	}
	check := func(ctx context.Context) error {
		if err := boundary(); err != nil {
			return err
		}
		for name, want := range witnesses {
			again, err := intrusionBackendObserverRead(observer, name)
			if err != nil || !bytes.Equal(again, want) {
				return errors.Join(errors.New("归档期间原观察记录改变"), err)
			}
		}
		if resuming {
			latest, position, err := intrusionStartupRetirementLocations(root, retired)
			if err != nil || position != moved || latest != roots {
				return errors.Join(errors.New("核验期间启动退役进度改变"), err)
			}
		}
		if err := matchIntrusionStartupRetirement(ctx, image, roots, moved); err != nil {
			return err
		}
		named, namedErr := root.Lstat(intrusionStartupArchiveDirectory)
		if archive == nil {
			if !errors.Is(namedErr, os.ErrNotExist) || !s.intrusionManifestAnchorCurrent(root) {
				return errors.New("启动归档缺失状态在预检期间改变")
			}
			return ctx.Err()
		}
		opened, err := archive.Stat(".")
		if err != nil || namedErr != nil || !hardeningJournalDirectoryInfo(named) ||
			!os.SameFile(opened, named) || !s.intrusionManifestAnchorCurrent(root) {
			return errors.New("启动归档命名祖先改变")
		}
		return ctx.Err()
	}
	if publish && !resuming {
		if err = publishIntrusionStartupArchive(ctx, archive, name, raw, check); err != nil {
			return nil, err
		}
		_, saved, err = intrusionRejoinRead(archive, name, name, intrusionStartupArchiveBytes)
		if err != nil || !saved.Exists || saved.SHA256 != hardeningJournalDigest(raw) {
			return nil, errors.Join(errors.New("原启动归档读回失败"), err)
		}
	} else if err = check(ctx); err != nil {
		return nil, err
	}
	if err = observe(intrusionStartupArchivedReplacement{ledger, model, native}); err != nil {
		return nil, err
	}
	positionAfter, steadyAfter, err := control.steadyFilePosition(definition, ledger, cleanup)
	if err != nil || positionAfter != position || steadyAfter != steady {
		return nil, errors.Join(errors.New("归档观察期间永久启动文件改变"), err)
	}
	if err = check(ctx); err != nil {
		return nil, err
	}
	if archive != nil {
		_, again, err := intrusionRejoinRead(archive, name, name, intrusionStartupArchiveBytes)
		if err != nil || again != saved {
			return nil, errors.Join(errors.New("归档观察期间已发布归档改变"), err)
		}
	}
	return &intrusionStartupVerifiedArchive{image, saved}, nil
}
