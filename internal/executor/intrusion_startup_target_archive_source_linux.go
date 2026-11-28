//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"time"
)

// Package-only fixed source. No RPC/configuration selects a path, reader,
// native command or recovery identity. Each capture opens the original roots
// anew; historical validation finishes before a live native reader is opened.
type intrusionStartupTargetArchiveSource struct {
	s                                                            *Service
	lock                                                         *os.File
	g                                                            intrusionBackendGuard
	guard                                                        []byte
	control                                                      *intrusionStartupFileControl
	root, observer, definition, handoff, record, capture, native *os.Root
	ledger                                                       intrusionStartupRestartLedger
	records                                                      intrusionStartupTargetConsumptionRecords
	model                                                        intrusionStartupProtectionModel
	witnesses                                                    map[string][]byte
	witnessPins                                                  map[string]intrusionRejoinPin
}

func (v *intrusionStartupTargetArchiveSource) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := v.s.intrusionStartupNoBackendDispatch(v.lock, v.g, v.guard); err != nil {
		return err
	}
	if !v.s.intrusionManifestAnchorCurrent(v.root) {
		return errors.New("目标归档原安全根改变")
	}
	for _, root := range []*os.Root{v.control.root, v.observer, v.definition, v.handoff, v.record, v.capture, v.native} {
		if err := intrusionFileRootCurrent(root, root.Name()); err != nil {
			return err
		}
	}
	for name, want := range v.witnesses {
		raw, pin, err := intrusionRejoinRead(v.observer, name, name, intrusionBackendArmBytes)
		if err != nil || pin != v.witnessPins[name] || !bytes.Equal(raw, want) {
			return errors.Join(errors.New("目标归档原独立观察文件身份或内容改变"), err)
		}
	}
	ledger, err := v.control.readStartupReplacementLedger(v.definition, v.handoff)
	if err != nil || !reflect.DeepEqual(ledger, v.ledger) {
		return errors.Join(errors.New("目标归档原替换账簿改变"), err)
	}
	records, err := v.s.readIntrusionStartupTargetConsumptionRecords(v.g, v.guard, v.ledger)
	if err != nil || !reflect.DeepEqual(records, v.records) {
		return errors.Join(errors.New("目标归档原决定、接收或加载记录改变"), err)
	}
	return ctx.Err()
}

// This private adapter exists for component tests; normal callers below
// always use the fixed live read-only implementation, never a public hook.
func (s *Service) captureIntrusionStartupTargetArchiveWithHealth(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte,
	read func(context.Context, *intrusionStartupTargetArchiveSource) (intrusionStartupLoadedTargetSteadyHealth, error),
) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if read == nil || g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil {
		return nil, errors.New("目标固定归档只读取原格式4和完整健康")
	}
	if err := s.intrusionStartupNoBackendDispatch(lock, g, guard); err != nil {
		return nil, err
	}
	v := &intrusionStartupTargetArchiveSource{s: s, lock: lock, g: g, guard: guard, witnesses: map[string][]byte{}, witnessPins: map[string]intrusionRejoinPin{}}
	var err error
	v.root, err = s.intrusionJournalRoot()
	if err != nil {
		return nil, err
	}
	defer v.root.Close()
	v.observer, _, err = s.intrusionBackendObserverRoot(g.ID, g.Attempt, false)
	if err != nil {
		return nil, err
	}
	defer v.observer.Close()
	for _, name := range []string{"arm.json", "fence.json", "observation.json"} {
		limit := int64(16 << 10)
		if name == "arm.json" {
			limit = intrusionBackendArmBytes
		}
		raw, pin, err := intrusionRejoinRead(v.observer, name, name, limit)
		if err != nil || !pin.Exists || pin.Mode != 0600 || len(raw) == 0 {
			return nil, errors.Join(errors.New("目标归档缺原完整独立观察"), err)
		}
		v.witnesses[name], v.witnessPins[name] = raw, pin
	}
	arm, err := intrusionBackendArmDecode(v.witnesses["arm.json"])
	if err != nil || arm.ID != g.ID || arm.Attempt != g.Attempt || arm.GuardSHA256 != hardeningJournalDigest(guard) || !reflect.DeepEqual(arm.Guard, g) {
		return nil, errors.Join(errors.New("目标归档观察器与原守卫不同"), err)
	}
	for name, state := range map[string]string{"fence.json": "fenced", "observation.json": "needs_attention"} {
		if _, err = intrusionBackendObserverRecordDecode(v.witnesses[name], arm, state); err != nil {
			return nil, err
		}
	}
	v.control, err = s.openIntrusionStartupFileControl(lock, g, guard, false)
	if err != nil {
		return nil, err
	}
	defer v.control.Close()
	v.definition, _, err = intrusionBackendOpenPrivate(v.control.root, intrusionStartupDefinitionDirectory, false)
	if err != nil {
		return nil, err
	}
	defer v.definition.Close()
	v.handoff, _, err = intrusionBackendOpenPrivate(v.definition, intrusionStartupHandoffDirectory, false)
	if err != nil {
		return nil, err
	}
	defer v.handoff.Close()
	v.ledger, err = v.control.readStartupReplacementLedger(v.definition, v.handoff)
	if err != nil {
		return nil, err
	}
	v.records, err = s.readIntrusionStartupTargetConsumptionRecords(g, guard, v.ledger)
	if err != nil {
		return nil, err
	}
	v.record, err = s.intrusionStartupProtectionRoot(g, false)
	if err != nil {
		return nil, err
	}
	defer v.record.Close()
	v.model, err = readIntrusionStartupProtectedModel(v.record, g, guard)
	if err != nil {
		return nil, err
	}
	v.capture, err = openIntrusionStartupLedger(v.root, intrusionStartupGateDirectory, g)
	if err != nil {
		return nil, err
	}
	defer v.capture.Close()
	if err = s.validateIntrusionStartupProtectedCapture(v.capture, v.capture.Name(), g, v.model); err != nil {
		return nil, err
	}
	v.native, _, err = intrusionBackendOpenPrivate(v.record, "native", false)
	if err != nil {
		return nil, err
	}
	defer v.native.Close()
	files, err := v.control.loadedTargetSteadyFileState(v.definition, v.native, v.model, v.ledger, v.records)
	if err != nil {
		return nil, err
	}
	factory, err := s.readIntrusionStartupTargetFactoryOriginals(ctx, g, guard, v.ledger, v.records)
	if err != nil {
		return nil, err
	}
	before, err := intrusionStartupTargetArchiveEvidenceImage(ctx, v.root, g, guard, v.ledger, v.records, factory, files, v.witnesses)
	if err != nil {
		return nil, err
	}
	if _, err = decodeIntrusionStartupTargetArchiveProtocol(before); err != nil {
		return nil, err
	}
	if err = v.check(ctx); err != nil {
		return nil, err
	}
	// No socket, runtime query or archive publication occurs before the complete
	// historical graph has qualified. The fixed reader only observes.
	health, err := read(ctx, v)
	if err != nil {
		return nil, err
	}
	after, err := intrusionStartupTargetArchiveImage(ctx, v.root, g, guard, v.ledger, v.records, health, v.witnesses)
	if err != nil || !bytes.Equal(before, after) {
		return nil, errors.Join(errors.New("目标归档健康读取期间完整原件或配置身份改变"), err)
	}
	if err = v.check(ctx); err != nil {
		return nil, err
	}
	return after, ctx.Err()
}

func (s *Service) readIntrusionStartupTargetArchiveHealth(ctx context.Context, v *intrusionStartupTargetArchiveSource) (intrusionStartupLoadedTargetSteadyHealth, error) {
	var empty intrusionStartupLoadedTargetSteadyHealth
	if err := v.check(ctx); err != nil {
		return empty, err
	}
	if err := intrusionStartupProtectedNamespace(v.g); err != nil {
		return empty, err
	}
	kernel, err := openIntrusionNftCAS()
	if err != nil {
		return empty, err
	}
	defer kernel.Close()
	observe := func(ctx context.Context, absent bool) (intrusionStartupTargetCoverage, intrusionStartupProtectionOriginSnapshot, error) {
		return s.observeIntrusionStartupLoadedTargetCleanup(ctx, v.lock, kernel, v.record, v.native, v.g, v.guard, v.model, v.ledger, v.records, v.check, absent)
	}
	sample := func(ctx context.Context) (intrusionStartupLoadedTargetHealthSample, error) {
		return s.readIntrusionStartupLoadedTargetHealthSample(ctx, v.lock, v.native, v.g, v.guard, v.model, v.ledger, v.records, v.check, observe)
	}
	return s.observeIntrusionStartupLoadedTargetHealthWithFactory(ctx, v.g, v.guard, v.ledger, v.records, sample)
}

// Fixed normal-service entry, currently private and not a public feature or
// old-backend closure. Archive evidence cannot close pending guard/fence.
func (s *Service) publishIntrusionStartupLoadedTargetArchive(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte) (intrusionStartupProtocolTargetArchive, error) {
	return s.publishIntrusionStartupLoadedTargetArchiveWithHealth(ctx, lock, g, guard, s.readIntrusionStartupTargetArchiveHealth)
}

func (s *Service) publishIntrusionStartupLoadedTargetArchiveWithHealth(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte,
	read func(context.Context, *intrusionStartupTargetArchiveSource) (intrusionStartupLoadedTargetSteadyHealth, error),
) (out intrusionStartupProtocolTargetArchive, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return out, err
	}
	defer root.Close()
	initial, err := s.captureIntrusionStartupTargetArchiveWithHealth(ctx, lock, g, guard, read)
	if err != nil {
		return out, err
	}
	if !s.intrusionManifestAnchorCurrent(root) {
		return out, errors.New("目标归档创建前原安全根改变")
	}
	archive, _, err := intrusionBackendOpenPrivate(root, intrusionStartupArchiveDirectory, true)
	if err != nil {
		return out, err
	}
	defer archive.Close()
	capture := func(ctx context.Context) ([]byte, error) {
		checkAnchor := func() error {
			if !s.intrusionManifestAnchorCurrent(root) {
				return errors.New("目标归档原安全根改变")
			}
			return intrusionFileRootCurrent(archive, archive.Name())
		}
		if err := checkAnchor(); err != nil {
			return nil, err
		}
		raw, err := s.captureIntrusionStartupTargetArchiveWithHealth(ctx, lock, g, guard, read)
		if err != nil || !bytes.Equal(raw, initial) {
			return nil, errors.Join(errors.New("目标固定归档边界完整原件或当前健康改变"), err)
		}
		if err = checkAnchor(); err != nil {
			return nil, err
		}
		return raw, ctx.Err()
	}
	return publishIntrusionStartupProtocolTargetArchive(ctx, archive, g, capture)
}
