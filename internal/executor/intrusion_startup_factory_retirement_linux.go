//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const intrusionFactoryRetiredDirectory = "intrusion-factory-retired"
const intrusionFactoryRetiredBase = "factory"
const intrusionFactoryRetirementIntentLeaf = "intent.json"
const intrusionFactoryRetirementReceiptLeaf = "retired.json"

type intrusionStartupFactoryCurrentReader = func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error)

type intrusionFactoryRetirementIntent struct {
	Format      int                              `json:"format"`
	Kind        string                           `json:"kind"`
	ID          string                           `json:"id"`
	Attempt     string                           `json:"attempt"`
	GuardSHA256 string                           `json:"guard_sha256"`
	Terminal    intrusionRejoinPin               `json:"terminal"`
	Archive     intrusionRejoinPin               `json:"archive"`
	Base        intrusionRejoinPin               `json:"base"`
	Observed    intrusionStartupCloseObservation `json:"observed"`
}
type intrusionFactoryRetirementReceipt struct {
	Format  int                `json:"format"`
	State   string             `json:"state"`
	ID      string             `json:"id"`
	Attempt string             `json:"attempt"`
	Intent  intrusionRejoinPin `json:"intent"`
	At      string             `json:"at"`
	WallNS  int64              `json:"wall_ns"`
}
type intrusionFactoryRetirementRecords struct {
	Intent     intrusionFactoryRetirementIntent
	IntentPin  intrusionRejoinPin
	IntentRaw  []byte
	Receipt    intrusionFactoryRetirementReceipt
	ReceiptPin intrusionRejoinPin
	ReceiptRaw []byte
}

// Fixed private child and a NO_XDEV/no-links descriptor check. The returned
// os.Root and the checked openat2 descriptor must identify the same directory.
func openIntrusionFactoryPrivate(parent *os.Root, name string, create bool) (*os.Root, error) {
	child, _, e := intrusionBackendOpenPrivate(parent, name, create)
	if e != nil {
		return nil, e
	}
	f, e := parent.Open(".")
	if e != nil {
		child.Close()
		return nil, e
	}
	defer f.Close()
	fd, e := unix.Openat2(int(f.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		child.Close()
		return nil, e
	}
	probe := os.NewFile(uintptr(fd), name)
	defer probe.Close()
	a, e := child.Stat(".")
	b, be := probe.Stat()
	if e != nil || be != nil || !os.SameFile(a, b) {
		child.Close()
		return nil, errors.Join(errors.New("配置退役目录描述符身份不同"), e, be)
	}
	return child, nil
}
func intrusionFactoryExactNames(root *os.Root, want []string) error {
	f, e := root.Open(".")
	if e != nil {
		return e
	}
	defer f.Close()
	names, e := f.Readdirnames(len(want) + 1)
	if e != nil && !errors.Is(e, io.EOF) {
		return e
	}
	slices.Sort(names)
	expected := slices.Clone(want)
	slices.Sort(expected)
	if !slices.Equal(names, expected) {
		return errors.New("配置退役目录含缺失、未知或其他原尝试")
	}
	return intrusionFileRootCurrent(root, root.Name())
}
func (s *Service) intrusionFactoryRetirementRoot(g intrusionBackendGuard, create bool) (*os.Root, error) {
	parent, e := s.intrusionFactoryStateParent()
	if e != nil {
		return nil, e
	}
	defer parent.Close()
	top, e := openIntrusionFactoryPrivate(parent, intrusionFactoryRetiredDirectory, create)
	if e != nil {
		return nil, e
	}
	defer top.Close()
	f, e := top.Open(".")
	if e != nil {
		return nil, e
	}
	names, e := f.Readdirnames(intrusionStartupArchiveCount + 1)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) || len(names) > intrusionStartupArchiveCount {
		return nil, errors.New("配置退役库存超限")
	}
	for _, n := range names {
		if !intrusionStartupOperationNameValid(n) {
			return nil, errors.New("配置退役库存含未知名称")
		}
	}
	return openIntrusionFactoryPrivate(top, intrusionBackendOperationName(g), create)
}
func (s *Service) intrusionFactoryOriginalContext(id string) (intrusionStartupPublishedCurrentTargetTerminal, intrusionStartupProtocolTargetArchive, error) {
	return s.intrusionFactoryOriginalContextWithContext(context.Background(), id)
}

func (s *Service) intrusionFactoryOriginalContextWithContext(ctx context.Context, id string) (intrusionStartupPublishedCurrentTargetTerminal, intrusionStartupProtocolTargetArchive, error) {
	if e := ctx.Err(); e != nil {
		return intrusionStartupPublishedCurrentTargetTerminal{}, intrusionStartupProtocolTargetArchive{}, e
	}
	var p intrusionStartupPublishedCurrentTargetTerminal
	var a intrusionStartupProtocolTargetArchive
	stored, pin, e := s.readIntrusionStartupTargetTerminal(id)
	if e != nil {
		return p, a, e
	}
	p = intrusionStartupPublishedCurrentTargetTerminal{stored, pin}
	g, e := intrusionStartupCurrentPublishedGuard(p)
	if e != nil {
		return p, a, e
	}
	image, e := s.intrusionBackendHistoryImageReadContext(ctx)
	if e != nil {
		return p, a, e
	}
	if _, e = qualifyIntrusionStartupTargetTerminalHistory(image, stored.raw, id); e != nil {
		return p, a, e
	}
	raw := image.Data[intrusionStartupArchiveDirectory+"/"+stored.record.Archive.Label]
	decoded, e := decodeIntrusionStartupTargetArchiveProtocol(raw)
	if e != nil || !bytes.Equal(decoded.Guard, stored.record.Guard) {
		return p, a, errors.Join(errors.New("配置退役缺原完整协议归档"), e)
	}
	a = intrusionStartupProtocolTargetArchive{decoded, stored.record.Archive}
	if g.Startup.TicketMetadata != 1 {
		return p, a, errors.New("配置退役只接受原明确票据能力")
	}
	again, againPin, e := s.readIntrusionStartupTargetTerminal(id)
	if e != nil || againPin != p.pin || !bytes.Equal(again.raw, p.candidate.raw) {
		return p, a, errors.Join(errors.New("配置退役读取期间原终态身份改变"), e)
	}
	return p, a, nil
}
func qualifyIntrusionFactoryRetirementIntent(i intrusionFactoryRetirementIntent, p intrusionStartupPublishedCurrentTargetTerminal, a intrusionStartupProtocolTargetArchive) error {
	g, e := intrusionStartupCurrentPublishedGuard(p)
	if e != nil {
		return e
	}
	b := i.Base
	if i.Format != 1 || i.Kind != "retire-current-target-factory-v1" || i.ID != g.ID || i.Attempt != g.Attempt || i.GuardSHA256 != p.candidate.record.Pending.SHA256 || i.Terminal != p.pin || i.Archive != a.pin ||
		!b.Exists || b.Label != intrusionFactoryTransitionDirectory+"/" || b.Mode != uint32(os.ModeDir|0700) || b.UID != 0 || b.GID != 0 || b.Device == 0 || b.Inode == 0 || b.Size != 0 || b.Modified != 0 || b.Changed != 0 || b.SHA256 != "" {
		return errors.New("配置退役意图未绑定原终态、归档或目录")
	}
	raw, e := json.Marshal(a.image)
	if e != nil {
		return e
	}
	auth := intrusionStartupCloseAuthorization{1, "current-target-close-v1", g.ID, g.Attempt, i.GuardSHA256, p.candidate.record.Pending, p.pin, i.Observed, ""}
	_, e = qualifyIntrusionStartupCloseAuthorization(auth, p.candidate.record, g, p.pin, append(raw, '\n'))
	return e
}
func readIntrusionFactoryRetirementRecords(root *os.Root, p intrusionStartupPublishedCurrentTargetTerminal, a intrusionStartupProtocolTargetArchive) (r intrusionFactoryRetirementRecords, e error) {
	f, e := root.Open(".")
	if e != nil {
		return r, e
	}
	names, e := f.Readdirnames(4)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) || len(names) > 3 {
		return r, errors.New("配置退役记录数量未知")
	}
	for _, n := range names {
		if n != intrusionFactoryRetiredBase && n != intrusionFactoryRetirementIntentLeaf && n != intrusionFactoryRetirementReceiptLeaf {
			return r, errors.New("配置退役含未知原件")
		}
	}
	r.IntentRaw, r.IntentPin, e = intrusionRejoinRead(root, intrusionFactoryRetirementIntentLeaf, intrusionFactoryRetirementIntentLeaf, intrusionStartupCloseRecordBytes)
	if e != nil {
		return r, e
	}
	r.ReceiptRaw, r.ReceiptPin, e = intrusionRejoinRead(root, intrusionFactoryRetirementReceiptLeaf, intrusionFactoryRetirementReceiptLeaf, 8192)
	if e != nil {
		return r, e
	}
	if !r.IntentPin.Exists {
		if r.ReceiptPin.Exists || slices.Contains(names, intrusionFactoryRetiredBase) {
			return r, errors.New("已有配置退役目录却缺原意图")
		}
		return r, nil
	}
	if !intrusionStartupClosureFilePin(r.IntentPin) || !intrusionStartupRestartCanonical(r.IntentRaw, &r.Intent) {
		return r, errors.New("配置退役原意图不完整")
	}
	if e = qualifyIntrusionFactoryRetirementIntent(r.Intent, p, a); e != nil {
		return r, e
	}
	if r.ReceiptPin.Exists {
		var w intrusionStartupCurrentRetirementTickets
		if json.Unmarshal([]byte(r.Intent.Observed.CurrentTickets), &w) != nil || !intrusionStartupClosureFilePin(r.ReceiptPin) || !intrusionStartupRestartCanonical(r.ReceiptRaw, &r.Receipt) || r.Receipt.Format != 1 || r.Receipt.State != "factory-moved-synced" || r.Receipt.ID != r.Intent.ID || r.Receipt.Attempt != r.Intent.Attempt || r.Receipt.Intent != r.IntentPin || r.Receipt.WallNS < w.RecordedWallNS || !hardeningCanonicalTime(r.Receipt.At) || time.Unix(0, r.Receipt.WallNS).UTC().Format(time.RFC3339) != r.Receipt.At {
			return r, errors.New("配置退役回执未绑定原意图和确切时间")
		}
	}
	return r, intrusionFileRootCurrent(root, root.Name())
}

// Verify the original WHOLE base, sole operation and all four immutable files.
// Moving the base changes only its directory timestamps, which are explicitly
// normalized; the operation and four descendant file identities stay exact.
func verifyIntrusionFactoryOriginalTree(base *os.Root, g intrusionBackendGuard, a intrusionStartupProtocolTargetArchive, want intrusionRejoinPin) error {
	if e := intrusionFactoryExactNames(base, []string{intrusionBackendOperationName(g)}); e != nil {
		return e
	}
	got, e := intrusionStartupSteadyDirectoryPin(base, intrusionFactoryTransitionDirectory+"/")
	if e != nil || got != want {
		return errors.Join(errors.New("配置退役原base身份改变"), e)
	}
	op, e := openIntrusionFactoryPrivate(base, intrusionBackendOperationName(g), false)
	if e != nil {
		return e
	}
	defer op.Close()
	if e = intrusionFactoryExactNames(op, intrusionStartupTargetFactoryOriginalNames[:]); e != nil {
		return e
	}
	pin, e := intrusionStartupSteadyDirectoryPin(op, a.image.Factory.Directory.Label)
	if e != nil || pin != a.image.Factory.Directory {
		return errors.Join(errors.New("配置退役原操作目录身份不同"), e)
	}
	for j, n := range intrusionStartupTargetFactoryOriginalNames {
		raw, p, e := intrusionRejoinRead(op, n, n, 48<<10)
		if e != nil || p != a.image.Factory.Pins[j] || !bytes.Equal(raw, a.image.Factory.Raw[j]) {
			return errors.Join(errors.New("配置退役原四件身份或字节改变"), e)
		}
		fd, e := op.Open(".")
		if e != nil {
			return e
		}
		probe, e := unix.Openat2(int(fd.Fd()), n, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
		fd.Close()
		if e != nil {
			return e
		}
		file := os.NewFile(uintptr(probe), n)
		st, e := file.Stat()
		file.Close()
		if e != nil {
			return e
		}
		q, e := intrusionRejoinPinFor(n, st, raw)
		if e != nil || q != p {
			return errors.Join(errors.New("配置退役文件描述符不同"), e)
		}
	}
	return intrusionFactoryExactNames(base, []string{intrusionBackendOperationName(g)})
}

func (s *Service) openIntrusionRetiredFactory(g intrusionBackendGuard) (*os.Root, intrusionFactoryRetirementRecords, error) {
	var records intrusionFactoryRetirementRecords
	p, a, e := s.intrusionFactoryOriginalContext(g.ID)
	if e != nil {
		return nil, records, e
	}
	return s.openIntrusionRetiredFactoryWithOriginal(g, p, a)
}

// Caller has already qualified the exact immutable security graph. Keep the
// normal opener's full StateDir checks, without re-reading that same graph
// for every physical record in a shared, paired workspace observation.
func (s *Service) openIntrusionRetiredFactoryWithOriginal(g intrusionBackendGuard, p intrusionStartupPublishedCurrentTargetTerminal, a intrusionStartupProtocolTargetArchive) (*os.Root, intrusionFactoryRetirementRecords, error) {
	var records intrusionFactoryRetirementRecords
	expected, e := intrusionBackendGuardEncode(g)
	if e != nil || !bytes.Equal(expected, p.candidate.record.Guard) {
		return nil, records, errors.New("退役配置不是原guard")
	}
	parent, e := s.intrusionFactoryStateParent()
	if e != nil {
		return nil, records, e
	}
	defer parent.Close()
	if _, e = parent.Lstat(intrusionFactoryTransitionDirectory); !errors.Is(e, os.ErrNotExist) {
		return nil, records, errors.New("原或外来活动配置目录仍存在")
	}
	r, e := s.intrusionFactoryRetirementRoot(g, false)
	if e != nil {
		return nil, records, e
	}
	defer r.Close()
	records, e = readIntrusionFactoryRetirementRecords(r, p, a)
	if e != nil || !records.IntentPin.Exists || !records.ReceiptPin.Exists {
		return nil, records, errors.Join(errors.New("退役配置缺原完整意图和同步回执"), e)
	}
	if e = intrusionFactoryExactNames(r, []string{intrusionFactoryRetiredBase, intrusionFactoryRetirementIntentLeaf, intrusionFactoryRetirementReceiptLeaf}); e != nil {
		return nil, records, e
	}
	base, e := openIntrusionFactoryPrivate(r, intrusionFactoryRetiredBase, false)
	if e != nil {
		return nil, records, e
	}
	defer base.Close()
	if e = verifyIntrusionFactoryOriginalTree(base, g, a, records.Intent.Base); e != nil {
		return nil, records, e
	}
	op, e := openIntrusionFactoryPrivate(base, intrusionBackendOperationName(g), false)
	if e != nil {
		return nil, records, e
	}
	if _, e = parent.Lstat(intrusionFactoryTransitionDirectory); !errors.Is(e, os.ErrNotExist) {
		op.Close()
		return nil, records, errors.New("读取退役配置期间活动目录出现")
	}
	return op, records, nil
}
func (s *Service) intrusionTargetFactoryRoot(g intrusionBackendGuard) (*os.Root, error) {
	root, _, e := s.intrusionFactoryTransitionRoot(g, false)
	if e == nil {
		return root, nil
	}
	parent, pe := s.intrusionFactoryStateParent()
	if pe != nil {
		return nil, errors.Join(e, pe)
	}
	defer parent.Close()
	if _, pe = parent.Lstat(intrusionFactoryTransitionDirectory); !errors.Is(pe, os.ErrNotExist) {
		return nil, e
	}
	root, _, e = s.openIntrusionRetiredFactory(g)
	return root, e
}
func (s *Service) intrusionRetiredFactoryFingerprint(g intrusionBackendGuard, guard []byte) (string, error) {
	root, _, e := s.openIntrusionRetiredFactory(g)
	if e != nil {
		return "", e
	}
	defer root.Close()
	raw, e := intrusionBackendGuardEncode(g)
	if e != nil || !bytes.Equal(raw, guard) {
		return "", errors.New("退役配置读取缺原guard")
	}
	pins := make([]intrusionRejoinPin, 4)
	for j, n := range intrusionStartupTargetFactoryOriginalNames {
		_, pins[j], e = intrusionRejoinRead(root, n, n, 48<<10)
		if e != nil {
			return "", e
		}
	}
	bytes, e := json.Marshal(pins)
	return hardeningJournalDigest(bytes), e
}

// No runtime action or archived program is executed by historical admission.
// All records, original physical files and normal security closure are required.
func (s *Service) intrusionFactoryRetiredAdmission() error {
	return s.intrusionFactoryRetiredAdmissionContext(context.Background())
}

func (s *Service) intrusionFactoryRetiredAdmissionContext(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	parent, e := s.intrusionFactoryStateParent()
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer parent.Close()
	top, e := openIntrusionFactoryPrivate(parent, intrusionFactoryRetiredDirectory, false)
	if errors.Is(e, os.ErrNotExist) {
		image, ie := s.intrusionBackendHistoryImageReadContext(ctx)
		if errors.Is(ie, os.ErrNotExist) {
			return nil
		}
		if ie != nil {
			return ie
		}
		for n, raw := range image.Data {
			if e := ctx.Err(); e != nil {
				return e
			}
			if strings.HasPrefix(n, intrusionStartupTerminals+"/") {
				var t intrusionStartupTargetTerminal
				if json.Unmarshal(raw, &t) == nil && t.Format == 3 {
					return errors.New("当前目标终态缺物理配置退役记录")
				}
			}
		}
		return nil
	}
	if e != nil {
		return e
	}
	defer top.Close()
	f, e := top.Open(".")
	if e != nil {
		return e
	}
	names, e := f.Readdirnames(intrusionStartupArchiveCount + 1)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) || len(names) == 0 || len(names) > intrusionStartupArchiveCount {
		return errors.New("配置退役库存部分或超限")
	}
	for _, name := range names {
		if e := ctx.Err(); e != nil {
			return e
		}
		if !intrusionStartupOperationNameValid(name) {
			return errors.New("配置退役库存含未知原件")
		}
		p, archive, e := s.intrusionFactoryOriginalContextWithContext(ctx, name[:32])
		if e != nil {
			return e
		}
		g, e := intrusionStartupCurrentPublishedGuard(p)
		if e != nil || intrusionBackendOperationName(g) != name {
			return errors.Join(errors.New("配置退役库存与原任务不同"), e)
		}
		// This exact graph was qualified immediately above. Reopening it here
		// would duplicate all parsing and, through the legacy wrapper, lose ctx.
		op, one, e := s.openIntrusionRetiredFactoryWithOriginal(g, p, archive)
		if e != nil {
			return e
		}
		op.Close()
		if e = s.intrusionStartupCurrentTargetHistoryClosedContext(ctx, g.ID); e != nil {
			return e
		}
		// Retain the second independent full observation and exact original pin.
		// A later valid-looking replacement cannot substitute another terminal.
		fresh, freshArchive, e := s.intrusionFactoryOriginalContextWithContext(ctx, g.ID)
		if e != nil {
			return e
		}
		if fresh.pin != p.pin || !bytes.Equal(fresh.candidate.raw, p.candidate.raw) {
			return errors.New("配置退役闭合读取期间原终态改变")
		}
		op, two, e := s.openIntrusionRetiredFactoryWithOriginal(g, fresh, freshArchive)
		if e != nil {
			return e
		}
		op.Close()
		if !reflect.DeepEqual(one, two) {
			return errors.New("配置退役闭合读取期间原记录改变")
		}
	}
	image, e := s.intrusionBackendHistoryImageReadContext(ctx)
	if e != nil {
		return e
	}
	for name, raw := range image.Data {
		if e := ctx.Err(); e != nil {
			return e
		}
		if strings.HasPrefix(name, intrusionStartupTerminals+"/") {
			var marker struct {
				Format int `json:"format"`
			}
			if json.Unmarshal(raw, &marker) != nil {
				return errors.New("配置退役关联终态损坏")
			}
			if marker.Format == 3 {
				id := strings.TrimSuffix(strings.TrimPrefix(name, intrusionStartupTerminals+"/"), ".json")
				_, g, e := decodeIntrusionStartupTargetTerminal(raw, id)
				if e != nil || !slices.Contains(names, intrusionBackendOperationName(g)) {
					return errors.Join(errors.New("当前终态未由相应物理配置退役覆盖"), e)
				}
			}
		}
	}
	return intrusionFactoryExactNames(top, names)
}

// A byte-identical replacement pending file is still a different transaction.
func (s *Service) intrusionFactoryRetirementPending(l *os.File, g intrusionBackendGuard, b []byte, p intrusionStartupPublishedCurrentTargetTerminal) error {
	if e := s.intrusionStartupNoBackendDispatch(l, g, b); e != nil {
		return e
	}
	root, e := s.intrusionJournalRoot()
	if e != nil {
		return e
	}
	defer root.Close()
	raw, pin, e := intrusionRejoinRead(root, intrusionPendingName, intrusionPendingName, intrusionBackendGuardBytes)
	if e != nil || pin != p.candidate.record.Pending || !bytes.Equal(raw, b) || !s.intrusionManifestAnchorCurrent(root) {
		return errors.Join(errors.New("配置退役原pending身份改变"), e)
	}
	return nil
}

func (s *Service) retireIntrusionStartupTargetFactory(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupRetiredTargetArchive, p intrusionStartupPublishedCurrentTargetTerminal) error {
	final := func(ctx context.Context, h intrusionStartupCurrentTargetHealth, finish func() error) error {
		return s.withIntrusionStartupCurrentFinalNative(ctx, g, h, finish)
	}
	return s.retireIntrusionStartupTargetFactoryWithChecks(ctx, l, g, b, a, p, s.observeIntrusionStartupCurrentTargetHealth, final)
}

func (s *Service) retireIntrusionStartupTargetFactoryWithChecks(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupRetiredTargetArchive, p intrusionStartupPublishedCurrentTargetTerminal, read intrusionStartupFactoryCurrentReader, final intrusionStartupCurrentFinalCheck) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if read == nil || final == nil {
		return errors.New("配置退役缺固定当前检查")
	}
	original, e := intrusionStartupCurrentPublishedGuard(p)
	if e != nil || !reflect.DeepEqual(g, original) || !bytes.Equal(b, p.candidate.record.Guard) {
		return errors.Join(errors.New("配置退役不是原完整guard"), e)
	}
	if e = s.intrusionJournalRequireLock(l); e != nil {
		return e
	}
	if a.archive.pin != p.candidate.record.Archive {
		return errors.New("配置退役归档不是原终态绑定")
	}
	if e = s.intrusionStartupTargetArchiveCurrent(g, b, a.archive); e != nil {
		return e
	}
	parent, e := s.intrusionFactoryStateParent()
	if e != nil {
		return e
	}
	defer parent.Close()
	anchor := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := s.intrusionFactoryRetirementPending(l, g, b, p); e != nil {
			return e
		}
		_, _, e := s.intrusionStartupClosingImage(g, p)
		return e
	}
	if e = anchor(); e != nil {
		return e
	}
	r, e := s.intrusionFactoryRetirementRoot(g, true)
	if e != nil {
		return e
	}
	defer r.Close()
	records, e := readIntrusionFactoryRetirementRecords(r, p, a.archive)
	if e != nil {
		return e
	}
	srcErr := func() error { _, e := parent.Lstat(intrusionFactoryTransitionDirectory); return e }()
	_, destErr := r.Lstat(intrusionFactoryRetiredBase)
	// Finish a known move without re-reading or replaying native state. The
	// original pending stays present, and closing it later requires new health.
	if errors.Is(srcErr, os.ErrNotExist) && destErr == nil {
		if !records.IntentPin.Exists {
			return errors.New("配置已移走但没有原持久意图，保留未知")
		}
		return s.finishIntrusionFactoryRetirement(ctx, l, g, b, parent, r, p, a.archive, records)
	}
	if srcErr != nil || !errors.Is(destErr, os.ErrNotExist) || records.ReceiptPin.Exists {
		return errors.New("配置退役原位置缺失、冲突或回执不符")
	}
	base, e := openIntrusionFactoryPrivate(parent, intrusionFactoryTransitionDirectory, false)
	if e != nil {
		return e
	}
	defer base.Close()
	basePin, e := intrusionStartupSteadyDirectoryPin(base, intrusionFactoryTransitionDirectory+"/")
	if e != nil {
		return e
	}
	if e = verifyIntrusionFactoryOriginalTree(base, g, a.archive, basePin); e != nil {
		return e
	}
	current, e := s.observeIntrusionStartupTargetTerminal(ctx, l, g, b, a, intrusionStartupCurrentTerminalReader(read))
	if e != nil {
		return e
	}
	if e = qualifyIntrusionStartupCurrentPublication(g, b, a, p.candidate, current); e != nil {
		return e
	}
	called, moved := false, false
	var finishErr error
	finish := func() error {
		if called {
			return errors.New("同次配置退役动作不能重放")
		}
		called = true
		finishErr = func() error {
			if e := anchor(); e != nil {
				return e
			}
			if e := verifyIntrusionFactoryOriginalTree(base, g, a.archive, basePin); e != nil {
				return e
			}
			if !records.IntentPin.Exists {
				authRaw, e := intrusionStartupCloseAuthorizationBody(g, p, *current.Health.Current)
				if e != nil {
					return e
				}
				var auth intrusionStartupCloseAuthorization
				if !intrusionStartupRestartCanonical(authRaw, &auth) {
					return errors.New("配置退役当前证明不完整")
				}
				intent := intrusionFactoryRetirementIntent{1, "retire-current-target-factory-v1", g.ID, g.Attempt, hardeningJournalDigest(b), p.pin, a.archive.pin, basePin, auth.Observed}
				if e = qualifyIntrusionFactoryRetirementIntent(intent, p, a.archive); e != nil {
					return e
				}
				raw, e := json.Marshal(intent)
				if e != nil {
					return e
				}
				raw = append(raw, '\n')
				if e = linkIntrusionStartupRecord(ctx, r, intrusionFactoryRetirementIntentLeaf, raw, func(context.Context) error {
					if e := anchor(); e != nil {
						return e
					}
					return verifyIntrusionFactoryOriginalTree(base, g, a.archive, basePin)
				}); e != nil {
					return e
				}
			}
			fresh, e := readIntrusionFactoryRetirementRecords(r, p, a.archive)
			if e != nil || !fresh.IntentPin.Exists || fresh.ReceiptPin.Exists {
				return errors.Join(errors.New("配置退役原意图发布未知"), e)
			}
			if records.IntentPin.Exists && (fresh.IntentPin != records.IntentPin || !bytes.Equal(fresh.IntentRaw, records.IntentRaw)) {
				return errors.New("配置退役原意图改变")
			}
			if e = anchor(); e != nil {
				return e
			}
			if e = verifyIntrusionFactoryOriginalTree(base, g, a.archive, fresh.Intent.Base); e != nil {
				return e
			}
			if _, e = r.Lstat(intrusionFactoryRetiredBase); !errors.Is(e, os.ErrNotExist) {
				return errors.New("配置退役目标已经存在")
			}
			if e = intrusionFileRootCurrent(parent, s.Config.StateDir); e != nil {
				return e
			}
			if e = intrusionFileRootCurrent(r, r.Name()); e != nil {
				return e
			}
			from, e := parent.Open(".")
			if e != nil {
				return e
			}
			defer from.Close()
			to, e := r.Open(".")
			if e != nil {
				return e
			}
			defer to.Close()
			if e = ctx.Err(); e != nil {
				return e
			}
			if e = unix.Renameat2(int(from.Fd()), intrusionFactoryTransitionDirectory, int(to.Fd()), intrusionFactoryRetiredBase, unix.RENAME_NOREPLACE); e != nil {
				return e
			}
			moved = true
			if e = from.Sync(); e != nil {
				return e
			}
			return to.Sync()
		}()
		return finishErr
	}
	if e = final(ctx, *current.Health.Current, finish); e != nil {
		return e
	}
	if finishErr != nil {
		return finishErr
	}
	if !called || !moved {
		return errors.New("最终检查没有完成配置原目录移动")
	}
	records, e = readIntrusionFactoryRetirementRecords(r, p, a.archive)
	if e != nil {
		return e
	}
	return s.finishIntrusionFactoryRetirement(ctx, l, g, b, parent, r, p, a.archive, records)
}

func (s *Service) finishIntrusionFactoryRetirement(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, parent, r *os.Root, p intrusionStartupPublishedCurrentTargetTerminal, a intrusionStartupProtocolTargetArchive, records intrusionFactoryRetirementRecords) error {
	check := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := s.intrusionFactoryRetirementPending(l, g, b, p); e != nil {
			return e
		}
		if _, _, e := s.intrusionStartupClosingImage(g, p); e != nil {
			return e
		}
		if e := intrusionFileRootCurrent(parent, s.Config.StateDir); e != nil {
			return e
		}
		if _, e := parent.Lstat(intrusionFactoryTransitionDirectory); !errors.Is(e, os.ErrNotExist) {
			return errors.New("配置原或外来活动目录重新出现")
		}
		fresh, e := readIntrusionFactoryRetirementRecords(r, p, a)
		if e != nil || fresh.IntentPin != records.IntentPin || !bytes.Equal(fresh.IntentRaw, records.IntentRaw) || !fresh.IntentPin.Exists {
			return errors.Join(errors.New("配置退役原意图改变或不存在"), e)
		}
		if records.ReceiptPin.Exists && (fresh.ReceiptPin != records.ReceiptPin || !bytes.Equal(fresh.ReceiptRaw, records.ReceiptRaw)) {
			return errors.New("配置退役已有回执改变")
		}
		base, e := openIntrusionFactoryPrivate(r, intrusionFactoryRetiredBase, false)
		if e != nil {
			return e
		}
		defer base.Close()
		return verifyIntrusionFactoryOriginalTree(base, g, a, records.Intent.Base)
	}
	if e := check(); e != nil {
		return e
	}
	if e := hardeningJournalSync(parent); e != nil {
		return e
	}
	if e := hardeningJournalSync(r); e != nil {
		return e
	}
	if !records.ReceiptPin.Exists {
		var witness intrusionStartupCurrentRetirementTickets
		if json.Unmarshal([]byte(records.Intent.Observed.CurrentTickets), &witness) != nil {
			return errors.New("配置退役缺原确切观察时间")
		}
		now := time.Now()
		if now.UnixNano() < witness.RecordedWallNS {
			return errors.New("配置退役回执时钟早于原意图，未改时钟或记录")
		}
		receipt := intrusionFactoryRetirementReceipt{1, "factory-moved-synced", g.ID, g.Attempt, records.IntentPin, now.UTC().Format(time.RFC3339), now.UnixNano()}
		raw, e := json.Marshal(receipt)
		if e != nil {
			return e
		}
		raw = append(raw, '\n')
		if e = linkIntrusionStartupRecord(ctx, r, intrusionFactoryRetirementReceiptLeaf, raw, func(context.Context) error {
			if e := check(); e != nil {
				return e
			}
			fresh, e := readIntrusionFactoryRetirementRecords(r, p, a)
			if e != nil || fresh.ReceiptPin.Exists {
				return errors.Join(errors.New("配置退役回执已有原件"), e)
			}
			return nil
		}); e != nil {
			return e
		}
	}
	if e := hardeningJournalSync(r); e != nil {
		return e
	}
	if e := check(); e != nil {
		return e
	}
	op, done, e := s.openIntrusionRetiredFactory(g)
	if e != nil {
		return e
	}
	op.Close()
	if !done.ReceiptPin.Exists {
		return errors.New("配置退役同步回执缺失")
	}
	return nil
}

// Full current-target closure stays internal until the normal recovery worker
// acquires the required product qualification. No request can supply adapters.
func (s *Service) completeIntrusionStartupCurrentTargetRecovery(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupRetiredTargetArchive, p intrusionStartupPublishedCurrentTargetTerminal) error {
	final := func(ctx context.Context, h intrusionStartupCurrentTargetHealth, finish func() error) error {
		return s.withIntrusionStartupCurrentFinalNative(ctx, g, h, finish)
	}
	return s.completeIntrusionStartupCurrentTargetRecoveryWithChecks(ctx, l, g, b, a, p, s.observeIntrusionStartupCurrentTargetHealth, final)
}
func (s *Service) completeIntrusionStartupCurrentTargetRecoveryWithChecks(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupRetiredTargetArchive, p intrusionStartupPublishedCurrentTargetTerminal, read intrusionStartupFactoryCurrentReader, final intrusionStartupCurrentFinalCheck) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if read == nil || final == nil {
		return errors.New("完整目标关闭缺固定检查")
	}
	if e := s.intrusionJournalRequireLock(l); e != nil {
		return e
	}
	original, e := intrusionStartupCurrentPublishedGuard(p)
	if e != nil || !reflect.DeepEqual(original, g) || !bytes.Equal(b, p.candidate.record.Guard) {
		return errors.Join(errors.New("完整目标关闭不是原guard"), e)
	}
	_, closing, e := s.intrusionStartupClosingImage(g, p)
	if e != nil {
		return e
	}
	if e = intrusionStartupCloseOwnerCurrent(ctx, g, closing); e != nil {
		return e
	}
	root, e := s.intrusionJournalRoot()
	if e != nil {
		return e
	}
	_, _, e = intrusionRejoinRead(root, intrusionPendingName, intrusionPendingName, intrusionBackendGuardBytes)
	_, missing := root.Lstat(intrusionPendingName)
	root.Close()
	if e != nil {
		return e
	}
	if errors.Is(missing, os.ErrNotExist) {
		if e = s.closeIntrusionStartupCurrentTargetPendingWithChecks(ctx, l, g, b, a, p, read, final); e != nil {
			return e
		}
		return s.intrusionPendingAdmission()
	}
	if missing != nil {
		return missing
	}
	if e = s.retireIntrusionStartupTargetFactoryWithChecks(ctx, l, g, b, a, p, read, final); e != nil {
		return e
	}
	if e = s.closeIntrusionStartupCurrentTargetPendingWithChecks(ctx, l, g, b, a, p, read, final); e != nil {
		return e
	}
	return s.intrusionPendingAdmission()
}
