//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// Current evidence for a later permanent incarnation, never the original
// handoff recipient. No write, ticket restoration, retirement or guard-close
// authority can be obtained from this value alone.
type intrusionStartupLaterTargetHealth struct {
	Manager                                            intrusionRejoinManagerIdentity
	Generation                                         uint32
	ActiveAddresses                                    []string
	TargetPresent                                      bool
	TargetPolicySHA256, RulesetSHA256, DirectorySHA256 string
	Archive                                            intrusionRejoinPin
	Factory                                            intrusionStartupTargetFactoryOriginals
}

type intrusionStartupLaterTargetSample struct {
	Manager           intrusionRejoinManagerIdentity
	Owner, Definition string
	Live              intrusionBackendPhaseLive
	Kernel            intrusionBackendKernelObservation
	Absent            intrusionStartupProtectionOriginSnapshot
	Factory           intrusionStartupTargetFactoryOriginals
}

func qualifyIntrusionStartupLaterTargetPair(g intrusionBackendGuard, guard []byte, archive intrusionStartupProtocolTargetArchive,
	a, b intrusionStartupLaterTargetSample, generation uint32,
) (intrusionStartupLaterTargetHealth, error) {
	return qualifyIntrusionStartupPermanentTargetPair(g, guard, archive, a, b, generation, false)
}

// Shared runtime/native checks; only the distinct profile-1 ticket proof
// admits the original recipient. The old entry remains successor-only.
func qualifyIntrusionStartupPermanentTargetPair(g intrusionBackendGuard, guard []byte, archive intrusionStartupProtocolTargetArchive,
	a, b intrusionStartupLaterTargetSample, generation uint32, currentTickets bool,
) (out intrusionStartupLaterTargetHealth, err error) {
	if currentTickets && (intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.TicketMetadata != 1) {
		return out, errors.New("原接收当前健康缺显式票据能力")
	}
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil || !bytes.Equal(archive.image.Guard, guard) ||
		!archive.pin.Exists || archive.pin.Label != intrusionBackendOperationName(g)+".json" || archive.pin.Mode != 0600 || !intrusionBackendDigestValid(archive.pin.SHA256) {
		return out, errors.New("后继目标健康缺原完整目标归档")
	}
	canonical, err := intrusionBackendGuardEncode(g)
	if err != nil || !bytes.Equal(canonical, guard) {
		return out, errors.Join(errors.New("后继目标健康不是原完整guard"), err)
	}
	if _, err = qualifyIntrusionStartupTargetConsumptionRecords(g, guard, archive.image.Ledger, archive.image.Target); err != nil {
		return out, err
	}
	ledger := archive.image.Ledger
	if a.Manager != b.Manager || a.Owner != ledger.Restart.ManagerOwner || b.Owner != a.Owner || a.Definition != b.Definition ||
		!reflect.DeepEqual(a.Factory, archive.image.Factory) || !reflect.DeepEqual(b.Factory, a.Factory) {
		return out, errors.New("后继目标成对服务、原管理器、定义或配置原件改变")
	}
	var current intrusionBackendObservation
	current.Legacy.PID, current.Legacy.ProcessStart = a.Live.Actions.PID, a.Live.Actions.ProcessStart
	if !intrusionRejoinManagerValid(a.Manager, current) {
		return out, errors.New("后继目标缺当前完整管理器身份")
	}
	later, err := intrusionStartupSteadyLifetime(a.Manager, ledger)
	if err != nil || !later && !currentTickets {
		return out, errors.Join(errors.New("后继目标不能借用原接收进程或冲突生命期"), err)
	}
	view, err := decodeIntrusionStartupRunningDefinition(a.Definition, g.Startup, a.Manager.PID, a.Manager.InvocationID, true)
	if err != nil || view.Kind != "steady" || view.Dirty {
		return out, errors.Join(errors.New("后继目标未运行在原永久定义"), err)
	}
	nativeBase := intrusionStartupProtectionDirectory + "/" + intrusionBackendOperationName(g) + "/" + g.Protection.Control + "/native/"
	var cleanup intrusionStartupTargetCleanupIntent
	if decodeIntrusionV2JSON(archive.image.Startup.Files[nativeBase+intrusionStartupProtectionCleanupIntentLeaf], &cleanup) != nil || generation < cleanup.Coverage.Generation+1 {
		return out, errors.New("后继目标观察早于原删除确认")
	}
	for _, s := range []intrusionStartupLaterTargetSample{a, b} {
		t := s.Absent.Table
		if t.Format != 1 || t.Table != g.Protection.Table || t.NetNS != g.Protection.NetNS || t.Generation != generation ||
			!t.AbsenceConfirmed || t.Present || t.MarkerMatched || t.MutationAuthorized || t.Handle != 0 ||
			t.IntentSHA256 != archive.image.Custody.Native[0].SHA256 || len(s.Absent.NativeTable) < 20 || len(s.Absent.NativeTable) > 24<<10 ||
			t.RawSHA256 != hardeningJournalDigest(s.Absent.NativeTable) || !reflect.DeepEqual(s.Absent.Shape, intrusionStartupProtectionShapeSnapshot{}) {
			return out, errors.New("后继目标缺原临时表的确切当前缺失")
		}
	}
	wire, err := json.Marshal(a.Live.Timing)
	if err != nil {
		return out, err
	}
	rows, err := intrusionLiveBansDecode(wire, a.Manager.PID, a.Manager.Start)
	if err != nil {
		return out, err
	}
	bans := make([]netip.Addr, 0, len(rows))
	for _, r := range rows {
		bans = append(bans, r.Address)
	}
	coverage, err := qualifyIntrusionStartupTargetRuntimeKernel(g, a.Manager.PID, a.Manager.Start, a.Live, b.Live, a.Kernel, b.Kernel, bans, generation)
	if err != nil {
		return out, err
	}
	return intrusionStartupLaterTargetHealth{a.Manager, generation, coverage.ActiveAddresses, coverage.TargetPresent, coverage.TargetPolicySHA256, coverage.RulesetSHA256, coverage.DirectorySHA256, archive.pin, b.Factory}, nil
}

// Actual fixed-path archive readback. A typed in-memory value is not enough;
// every boundary matches the original published inode and complete bytes.
func (s *Service) intrusionStartupTargetArchiveCurrent(g intrusionBackendGuard, guard []byte, want intrusionStartupProtocolTargetArchive) error {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	archive, _, err := intrusionBackendOpenPrivate(root, intrusionStartupArchiveDirectory, false)
	if err != nil {
		return err
	}
	defer archive.Close()
	name := intrusionBackendOperationName(g) + ".json"
	raw, pin, err := intrusionRejoinRead(archive, name, name, intrusionStartupArchiveBytes)
	if err != nil || pin != want.pin || !bytes.Equal(want.image.Guard, guard) {
		return errors.Join(errors.New("后继目标原归档身份改变"), err)
	}
	decoded, err := decodeIntrusionStartupTargetArchiveProtocol(raw)
	if err != nil || !reflect.DeepEqual(decoded, want.image) || !s.intrusionManifestAnchorCurrent(root) {
		return errors.Join(errors.New("后继目标原归档完整图像改变"), err)
	}
	return nil
}

// Native FD may later come from the strictly qualified retired location.
// Its original directory and all four original record identities stay fixed.
func intrusionStartupLaterTargetNativeCurrent(native *os.Root, archive intrusionStartupProtocolTargetArchive) error {
	if native == nil {
		return errors.New("后继目标缺原生记录目录")
	}
	before, err := native.Stat(".")
	if err != nil {
		return err
	}
	directory, err := native.Open(".")
	if err != nil {
		return err
	}
	entries, err := directory.ReadDir(5)
	directory.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) != 4 {
		return errors.New("后继目标原生记录不是完整固定四件")
	}
	for _, entry := range entries {
		if !slices.Contains([]string{intrusionStartupProtectionIntentLeaf, intrusionStartupProtectionOriginLeaf, intrusionStartupProtectionCleanupIntentLeaf, intrusionStartupProtectionCleanupReceiptLeaf}, entry.Name()) {
			return errors.New("后继目标原生记录含未知或未决对象")
		}
	}
	pin, err := intrusionStartupSteadyDirectoryPin(native, "native/")
	if err != nil || pin != archive.image.Custody.NativeDirectory {
		return errors.Join(errors.New("后继目标原生目录身份改变"), err)
	}
	for _, want := range archive.image.Custody.Native {
		_, have, err := intrusionRejoinRead(native, want.Label, want.Label, intrusionBackendArmBytes)
		if err != nil || have != want {
			return errors.Join(errors.New("后继目标原生确认文件身份改变"), err)
		}
	}
	after, err := native.Stat(".")
	if err != nil || !intrusionCleanupRecordSame(before, after) {
		return errors.Join(errors.New("后继目标读取期间原生目录库存改变"), err)
	}
	return intrusionFileRootCurrent(native, native.Name())
}

// Current permanent target AND original reverse slots must retain the sealed
// exchange inodes/images. This uses fixed slots without needing the active
// startup ledgers, so a later qualified retirement can keep observing them.
func (s *Service) intrusionStartupLaterTargetPermanentCurrent(g intrusionBackendGuard, archive intrusionStartupProtocolTargetArchive) error {
	op := intrusionStartupFileDirectory + "/" + intrusionBackendOperationName(g) + "/"
	var spec intrusionStartupFileSpec
	var intent intrusionStartupSteadyIntent
	format, fe := intrusionStartupTargetSteadyFormat(g.Startup)
	if !intrusionStartupTargetFactoryCanonical(archive.image.Startup.Files[op+"spec.json"], &spec) ||
		!intrusionStartupRestartCanonical(archive.image.Startup.Files[op+intrusionStartupDefinitionDirectory+"/"+intrusionStartupSteadyLeaf], &intent) ||
		spec.Format != 1 || fe != nil || intent.Format != format || spec.GuardSHA256 != hardeningJournalDigest(archive.image.Guard) || intent.GuardSHA256 != spec.GuardSHA256 {
		return errors.New("后继目标缺原永久文件和隔离槽绑定")
	}
	control := &intrusionStartupFileControl{s: s, g: g, trashPins: spec.TrashPins}
	var slots [2]*intrusionStartupSteadySlot
	for i, name := range intrusionStartupSteadyNames {
		slot, err := control.steadySlot(name)
		if err != nil {
			return err
		}
		slots[i] = slot
		defer slot.Close()
	}
	position, err := intrusionStartupSteadyPosition(slots, intent)
	if err != nil || position != len(intrusionStartupSteadyNames) {
		return errors.Join(errors.New("后继目标永久启动文件或原隔离槽身份改变"), err)
	}
	return nil
}

// Read-only observation for a later process, not a new lease for the old one.
// Original capture/target-loaded RPCs are intentionally not called: their
// original handles/paths and finite handoff window belong to the old process.
type intrusionStartupPermanentTargetSamples struct {
	First, Second intrusionStartupLaterTargetSample
	Generation    uint32
}

func (s *Service) observeIntrusionStartupLaterTargetHealth(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte,
	archive intrusionStartupProtocolTargetArchive, native *os.Root,
) (intrusionStartupLaterTargetHealth, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	samples, err := s.readIntrusionStartupPermanentTargetSamples(ctx, lock, g, guard, archive, native, nil)
	if err != nil {
		return intrusionStartupLaterTargetHealth{}, err
	}
	out, err := qualifyIntrusionStartupLaterTargetPair(g, guard, archive, samples.First, samples.Second, samples.Generation)
	if err != nil || ctx.Err() != nil {
		return intrusionStartupLaterTargetHealth{}, errors.Join(err, ctx.Err())
	}
	return out, nil
}

func (s *Service) readIntrusionStartupPermanentTargetSamples(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte,
	archive intrusionStartupProtocolTargetArchive, native *os.Root, tickets *[2]intrusionCurrentTicketObservation,
) (out intrusionStartupPermanentTargetSamples, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if tickets != nil && (intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.TicketMetadata != 1) {
		return out, errors.New("当前永久目标缺原显式票据能力")
	}
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil || s.Config.Inspect == nil {
		return out, errors.New("后继目标缺固定格式4和只读观察器")
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return out, err
	}
	check := func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.intrusionStartupNoBackendDispatch(lock, g, guard); err != nil {
			return err
		}
		if err := s.intrusionStartupTargetArchiveCurrent(g, guard, archive); err != nil {
			return err
		}
		if err := intrusionStartupLaterTargetNativeCurrent(native, archive); err != nil {
			return err
		}
		if err := s.intrusionStartupLaterTargetPermanentCurrent(g, archive); err != nil {
			return err
		}
		boot, err := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
		var host unix.Stat_t
		if err != nil || string(boot) != p.BootID+"\n" || archive.image.Ledger.Scope.BootID != p.BootID || unix.Stat("/proc/1/ns/net", &host) != nil || host.Ino != g.Protection.NetNS || host.Ino != intrusionTargetNetNS() {
			return errors.New("后继目标不是原主机启动和当前主网络命名空间")
		}
		return ctx.Err()
	}
	if err = check(ctx); err != nil {
		return out, err
	}
	var model intrusionStartupProtectionModel
	modelRaw := archive.image.Startup.Files[intrusionStartupProtectionDirectory+"/"+intrusionBackendOperationName(g)+"/"+g.Protection.Control+"/model.json"]
	if decodeIntrusionV2JSON(modelRaw, &model) != nil {
		return out, errors.New("后继目标缺原保护模型")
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
	sample := func(ctx context.Context, index int) (v intrusionStartupLaterTargetSample, err error) {
		if err = check(ctx); err != nil {
			return v, err
		}
		read := s.intrusionReadOnlySession(ctx)
		text, err := read("/usr/bin/systemctl", "show", "fail2ban.service", "--property=MainPID,ActiveState")
		if err != nil {
			return v, err
		}
		pid, err := intrusionFail2banProcess(text)
		if err != nil {
			return v, err
		}
		start, err := intrusionReadProcessStart(read)
		if err != nil {
			return v, err
		}
		var current intrusionBackendObservation
		current.Legacy.PID, current.Legacy.ProcessStart = pid, start
		v.Manager, err = s.readIntrusionRejoinManager(ctx, current)
		if err != nil {
			return v, err
		}
		later, err := intrusionStartupSteadyLifetime(v.Manager, archive.image.Ledger)
		if err != nil || !later && tickets == nil {
			return v, errors.Join(errors.New("后继目标不能当作原接收进程"), err)
		}
		gone := []struct{ pid, start string }{{g.Startup.Manager.PID, g.Startup.Manager.Start}}
		if later {
			gone = append(gone, struct{ pid, start string }{strconv.FormatUint(uint64(archive.image.Ledger.Claim.PID), 10), strconv.FormatUint(archive.image.Ledger.Claim.Start, 10)})
		}
		for _, old := range gone {
			if _, err = s.intrusionOriginalProcessGone(old.pid, old.start); err != nil {
				return v, err
			}
		}
		v.Owner, err = s.intrusionStartupDefinitionOwner(ctx)
		if err != nil || v.Owner != archive.image.Ledger.Restart.ManagerOwner {
			return v, errors.Join(errors.New("后继目标systemd主体改变"), err)
		}
		v.Definition, err = s.Config.Inspect(ctx, "/usr/bin/systemctl", "show", "fail2ban.service", "--all", intrusionStartupProperties)
		if err != nil {
			return v, err
		}
		view, err := decodeIntrusionStartupRunningDefinition(v.Definition, g.Startup, pid, v.Manager.InvocationID, true)
		if err != nil || view.Kind != "steady" || view.Dirty {
			return v, errors.Join(errors.New("后继目标永久定义不一致"), err)
		}
		if err = s.requireIntrusionStartupLauncherProcess(pid, g.Startup); err != nil {
			return v, err
		}
		if err = s.requireStartupHandoffCredentials(ctx, v.Owner, g.Startup, "stock"); err != nil {
			return v, err
		}
		if err = s.intrusionStartupDefinitionIdle(ctx, v.Owner); err != nil {
			return v, err
		}
		v.Factory, err = s.readIntrusionStartupTargetFactoryOriginals(ctx, g, guard, archive.image.Ledger, archive.image.Target)
		if err != nil {
			return v, err
		}
		v.Live, err = s.observeIntrusionBackendPhaseForProcess(ctx, p, "persisted", nil, pid, start)
		if err != nil {
			return v, err
		}
		if tickets != nil {
			tickets[index], err = s.readIntrusionCurrentTickets(ctx, g, v.Manager)
			if err != nil {
				return v, err
			}
		}
		v.Absent, err = channel.observeStartupProtectionOrigin(ctx, native, model, generation)
		if err != nil {
			return v, err
		}
		v.Kernel, err = s.readIntrusionBackendKernelSample(ctx, p.TargetPolicy.Table)
		if err != nil {
			return v, err
		}
		again, err := s.readIntrusionRejoinManager(ctx, current)
		if err != nil || again != v.Manager {
			return v, errors.Join(errors.New("后继目标观察期间进程生命期改变"), err)
		}
		if err = check(ctx); err != nil {
			return v, err
		}
		return v, ctx.Err()
	}
	first, err := sample(ctx, 0)
	if err != nil {
		return out, err
	}
	second, err := sample(ctx, 1)
	if err != nil {
		return out, err
	}

	final, err := channel.generation(ctx)
	if err != nil || final != generation {
		return intrusionStartupPermanentTargetSamples{}, errors.Join(errors.New("后继目标完整核验期间内核代次改变"), err)
	}
	if err = check(ctx); err != nil {
		return intrusionStartupPermanentTargetSamples{}, err
	}
	return intrusionStartupPermanentTargetSamples{first, second, generation}, ctx.Err()
}
