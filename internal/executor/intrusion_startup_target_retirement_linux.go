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
	"time"

	"local/panel/internal/core"
)

const intrusionStartupTargetRetirementKind = "retire-target-startup-evidence-v1"

type intrusionStartupTargetRetirementIntent struct {
	Format          int                            `json:"format"`
	Kind            string                         `json:"kind"`
	ID              string                         `json:"id"`
	Attempt         string                         `json:"attempt"`
	GuardSHA256     string                         `json:"guard_sha256"`
	Archive         intrusionRejoinPin             `json:"archive"`
	FirstManager    intrusionRejoinManagerIdentity `json:"first_observed_manager"`
	FirstGeneration uint32                         `json:"first_observed_generation"`
	At              string                         `json:"at"`
	CurrentTickets  string                         `json:"current_tickets,omitempty"`
}

// Filesystem evidence only. This cannot enter the legacy previous-backend
// terminal, and is not a current-health value or permission to close guard.
type intrusionStartupRetiredTargetArchive struct {
	archive     intrusionStartupProtocolTargetArchive
	intent      intrusionRejoinPin
	directories [3]intrusionRejoinPin
}

func qualifyIntrusionStartupTargetRetirementHealth(g intrusionBackendGuard, guard []byte, archive intrusionStartupProtocolTargetArchive, h intrusionStartupLaterTargetHealth) error {
	return qualifyIntrusionStartupTargetRetirementRuntime(g, guard, archive, h, false)
}

func qualifyIntrusionStartupTargetRetirementRuntime(g intrusionBackendGuard, guard []byte, archive intrusionStartupProtocolTargetArchive, h intrusionStartupLaterTargetHealth, currentTickets bool) error {
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil || !bytes.Equal(archive.image.Guard, guard) || h.Archive != archive.pin || !reflect.DeepEqual(h.Factory, archive.image.Factory) ||
		h.Generation <= g.Protection.BeforeGeneration || h.Generation >= ^uint32(0)-1 || h.ActiveAddresses == nil || len(h.ActiveAddresses) > 512 ||
		!intrusionBackendDigestValid(h.RulesetSHA256) || !intrusionBackendDigestValid(h.DirectorySHA256) {
		return errors.New("目标退役缺独立后继当前健康和原归档绑定")
	}
	if err := qualifyIntrusionStartupTargetRetirementScope(g, archive, h.Manager, h.Generation, currentTickets); err != nil {
		return err
	}
	if h.TargetPresent {
		if !intrusionBackendDigestValid(h.TargetPolicySHA256) {
			return errors.New("目标退役缺完整当前目标策略")
		}
	} else if len(h.ActiveAddresses) != 0 || h.TargetPolicySHA256 != "" {
		return errors.New("目标退役当前封禁缺目标覆盖")
	}
	var previous netip.Addr
	for _, raw := range h.ActiveAddresses {
		a, err := netip.ParseAddr(raw)
		if err != nil || a.String() != raw || a.Zone() != "" || a.Is4In6() || previous.IsValid() && previous.Compare(a) >= 0 {
			return errors.New("目标退役当前地址不规范、重复或乱序")
		}
		previous = a
	}
	return nil
}

// First-observed fields are immutable historical audit facts, not a
// reconstructed current-health certificate or a renewable write lease.
func qualifyIntrusionStartupTargetRetirementManager(g intrusionBackendGuard, archive intrusionStartupProtocolTargetArchive, manager intrusionRejoinManagerIdentity, generation uint32) error {
	return qualifyIntrusionStartupTargetRetirementScope(g, archive, manager, generation, false)
}

func qualifyIntrusionStartupTargetRetirementScope(g intrusionBackendGuard, archive intrusionStartupProtocolTargetArchive, manager intrusionRejoinManagerIdentity, generation uint32, currentTickets bool) error {
	if currentTickets && (intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.TicketMetadata != 1) {
		return errors.New("当前退役范围缺原精确票据能力")
	}
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil || generation <= g.Protection.BeforeGeneration || generation >= ^uint32(0)-1 {
		return errors.New("目标退役初始观察范围无效")
	}
	var current intrusionBackendObservation
	current.Legacy.PID, current.Legacy.ProcessStart = manager.PID, manager.Start
	later, err := intrusionStartupSteadyLifetime(manager, archive.image.Ledger)
	if err != nil || !later && !currentTickets || !intrusionRejoinManagerValid(manager, current) {
		return errors.Join(errors.New("目标退役不能借用原接收进程或未知生命期"), err)
	}
	prefix := intrusionStartupProtectionDirectory + "/" + intrusionBackendOperationName(g) + "/" + g.Protection.Control + "/native/"
	var cleanup intrusionStartupTargetCleanupIntent
	if decodeIntrusionV2JSON(archive.image.Startup.Files[prefix+intrusionStartupProtectionCleanupIntentLeaf], &cleanup) != nil || cleanup.Coverage.Generation >= ^uint32(0)-1 || generation < cleanup.Coverage.Generation+1 {
		return errors.New("目标退役初始观察早于原删除确认")
	}
	return nil
}

func readIntrusionStartupTargetRetirementIntent(retired *os.Root, g intrusionBackendGuard, guard []byte, archive intrusionStartupProtocolTargetArchive) (out intrusionStartupTargetRetirementIntent, raw []byte, pin intrusionRejoinPin, exists bool, err error) {
	f, err := retired.Open(".")
	if err != nil {
		return out, nil, pin, false, err
	}
	names, err := f.Readdirnames(5)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(names) > 4 {
		return out, nil, pin, false, errors.New("目标退役库存超限")
	}
	if len(names) == 0 {
		return out, nil, pin, false, nil
	}
	for _, name := range names {
		if name != intrusionStartupRetirementIntentLeaf && !slices.Contains(intrusionStartupArchiveRoots[:], name) {
			return out, nil, pin, false, errors.New("目标退役含未知记录")
		}
	}
	limit := int64(8192)
	if g.Startup != nil && g.Startup.TicketMetadata == 1 {
		limit = intrusionStartupCurrentRetirementBytes
	}
	raw, pin, err = intrusionStartupReadRestartRecord(retired, intrusionStartupRetirementIntentLeaf, limit)
	if err != nil || !pin.Exists || !intrusionStartupRestartCanonical(raw, &out) || !intrusionStartupTargetRetirementVersion(g, out) || out.ID != g.ID || out.Attempt != g.Attempt || out.GuardSHA256 != hardeningJournalDigest(guard) || out.Archive != archive.pin ||
		!hardeningCanonicalTime(out.At) || out.At < g.StartedAt {
		return out, raw, pin, false, errors.Join(errors.New("目标退役缺原能力对应的完整意图，未降级或当缺失"), err)
	}
	if err = qualifyIntrusionStartupRetirementIntentEvidence(g, archive, out); err != nil {
		return out, raw, pin, false, err
	}
	return out, raw, pin, true, nil
}

func (s *Service) retireIntrusionStartupTargetArchive(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, archive intrusionStartupProtocolTargetArchive) (intrusionStartupRetiredTargetArchive, error) {
	if intrusionStartupTicketProfile(g.Startup) != nil {
		return intrusionStartupRetiredTargetArchive{}, errors.New("未知退役能力")
	}
	if g.Startup.TicketMetadata == 1 {
		return s.retireIntrusionStartupCurrentTargetArchiveWithHealth(ctx, lock, g, guard, archive, s.observeIntrusionStartupCurrentTargetHealth)
	}
	return s.retireIntrusionStartupTargetArchiveWithHealth(ctx, lock, g, guard, archive, s.observeIntrusionStartupLaterTargetHealth)
}

// Private component adapter only. The fixed service entry above always uses
// the actual later permanent reader; no RPC/configuration chooses a callback.
func (s *Service) retireIntrusionStartupTargetArchiveWithHealth(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, archive intrusionStartupProtocolTargetArchive,
	read func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupLaterTargetHealth, error),
) (out intrusionStartupRetiredTargetArchive, err error) {
	if read == nil || intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.TicketMetadata != 0 {
		return out, errors.New("旧后继退役不能省略新精确票据证明")
	}
	adapter := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupTargetRetirementObservation, error) {
		h, err := read(ctx, l, g, b, a, n)
		return intrusionStartupTargetRetirementObservation{Runtime: h}, err
	}
	return s.retireIntrusionStartupTargetArchiveWithObservation(ctx, lock, g, guard, archive, adapter)
}

func (s *Service) retireIntrusionStartupTargetArchiveWithObservation(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, archive intrusionStartupProtocolTargetArchive,
	read func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupTargetRetirementObservation, error),
) (out intrusionStartupRetiredTargetArchive, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if read == nil || intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.Format != 4 || g.Protection == nil {
		return out, errors.New("目标退役只允许原格式4和固定后继读取")
	}
	if err = s.intrusionStartupNoBackendDispatch(lock, g, guard); err != nil {
		return out, err
	}
	if err = s.intrusionStartupTargetArchiveCurrent(g, guard, archive); err != nil {
		return out, err
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return out, err
	}
	defer root.Close()
	retired, err := intrusionStartupRetirementRoot(root, g, false)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return out, err
	}
	if retired != nil {
		defer func() { retired.Close() }()
	}
	var intent intrusionStartupTargetRetirementIntent
	var intentRaw []byte
	var intentPin intrusionRejoinPin
	exists := false
	if retired != nil {
		intent, intentRaw, intentPin, exists, err = readIntrusionStartupTargetRetirementIntent(retired, g, guard, archive)
		if err != nil {
			return out, err
		}
	}
	locations := func() (roots [3]*os.Root, moved int, err error) {
		if retired != nil {
			return intrusionStartupRetirementLocations(root, retired)
		}
		return [3]*os.Root{root, root, root}, 0, nil
	}
	anchors := func() error {
		if !s.intrusionManifestAnchorCurrent(root) {
			return errors.New("目标退役原安全根改变")
		}
		if retired != nil {
			if err := intrusionFileRootCurrent(retired, retired.Name()); err != nil {
				return err
			}
		}
		return nil
	}
	intentCurrent := func() error {
		if retired == nil {
			return nil
		}
		have, body, pin, present, e := readIntrusionStartupTargetRetirementIntent(retired, g, guard, archive)
		if e != nil {
			return e
		}
		if !exists {
			if present {
				return errors.New("目标退役意图在首次观察后出现，未覆盖或接管")
			}
			return nil
		}
		if !present || have != intent || pin != intentPin || !bytes.Equal(body, intentRaw) {
			return errors.New("目标退役原意图身份或完整字节改变")
		}
		return nil
	}
	observe := func(ctx context.Context) (h intrusionStartupTargetRetirementObservation, err error) {
		if err = ctx.Err(); err != nil {
			return h, err
		}
		if err = anchors(); err != nil {
			return h, err
		}
		if err = intentCurrent(); err != nil {
			return h, err
		}
		if err = s.intrusionStartupNoBackendDispatch(lock, g, guard); err != nil {
			return h, err
		}
		if err = s.intrusionStartupTargetArchiveCurrent(g, guard, archive); err != nil {
			return h, err
		}
		roots, moved, err := locations()
		if err != nil {
			return h, err
		}
		if !exists && moved != 0 {
			return h, errors.New("目标退役缺原意图但目录已经移动，未重建历史")
		}
		if err = matchIntrusionStartupRetirement(ctx, archive.image.Startup, roots, moved); err != nil {
			return h, err
		}
		record, err := openIntrusionStartupLedger(roots[1], intrusionStartupProtectionDirectory, g)
		if err != nil {
			return h, err
		}
		defer record.Close()
		native, _, err := intrusionBackendOpenPrivate(record, "native", false)
		if err != nil {
			return h, err
		}
		defer native.Close()
		if err = intrusionStartupLaterTargetNativeCurrent(native, archive); err != nil {
			return h, err
		}
		if err = s.intrusionStartupLaterTargetPermanentCurrent(g, archive); err != nil {
			return h, err
		}
		h, err = read(ctx, lock, g, guard, archive, native)
		if err != nil {
			return h, err
		}
		if err = qualifyIntrusionStartupTargetRetirementObservation(g, guard, archive, h); err != nil {
			return h, err
		}
		again, position, err := locations()
		if err != nil || again != roots || position != moved {
			return h, errors.Join(errors.New("目标健康核验期间退役位置改变"), err)
		}
		if err = matchIntrusionStartupRetirement(ctx, archive.image.Startup, again, position); err != nil {
			return h, err
		}
		if err = s.intrusionStartupTargetArchiveCurrent(g, guard, archive); err != nil {
			return h, err
		}
		if err = s.intrusionStartupNoBackendDispatch(lock, g, guard); err != nil {
			return h, err
		}
		if err = anchors(); err != nil {
			return h, err
		}
		if err = intentCurrent(); err != nil {
			return h, err
		}
		return h, ctx.Err()
	}
	first, err := observe(ctx)
	if err != nil {
		return out, err
	}
	if retired == nil {
		retired, err = intrusionStartupRetirementRoot(root, g, true)
		if err != nil {
			return out, err
		}
		defer retired.Close()
	}
	if !exists {
		intent = intrusionStartupTargetRetirementIntent{Format: 2, Kind: intrusionStartupTargetRetirementKind, ID: g.ID, Attempt: g.Attempt, GuardSHA256: hardeningJournalDigest(guard), Archive: archive.pin, FirstManager: first.Runtime.Manager, FirstGeneration: first.Runtime.Generation, At: core.Now()}
		if g.Startup.TicketMetadata == 1 {
			intent.Format, intent.Kind = 3, intrusionStartupCurrentRetirementKind
			recorded := time.Now()
			intent.At = recorded.UTC().Format(time.RFC3339)
			intent.CurrentTickets, err = intrusionStartupCurrentRetirementWitness(first.Current, recorded.UnixNano())
			if err != nil {
				return out, err
			}
		}
		intentRaw, err = json.Marshal(intent)
		if err != nil {
			return out, err
		}
		intentRaw = append(intentRaw, '\n')
		if len(intentRaw) > intrusionStartupCurrentRetirementBytes {
			return out, errors.New("当前退役意图超过固定上限")
		}
		beforeLink := func(ctx context.Context) error { _, err := observe(ctx); return err }
		if err = linkIntrusionStartupRecord(ctx, retired, intrusionStartupRetirementIntentLeaf, intentRaw, beforeLink); err != nil {
			return out, err
		}
		have, body, pin, present, e := readIntrusionStartupTargetRetirementIntent(retired, g, guard, archive)
		if e != nil || !present || have != intent || !bytes.Equal(body, intentRaw) {
			return out, errors.Join(errors.New("目标退役意图发布后原件不符"), e)
		}
		intentPin, exists = pin, true
	}
	check := func(ctx context.Context) error { _, err := observe(ctx); return err }
	if err = moveIntrusionStartupLedgers(ctx, root, retired, archive.image.Startup, check); err != nil {
		return out, err
	}
	for i, name := range intrusionStartupArchiveRoots {
		info, e := retired.Lstat(name)
		if e != nil {
			return out, e
		}
		out.directories[i], err = intrusionRejoinPinFor(name+"/", info, nil)
		if err != nil {
			return out, err
		}
	}
	out.archive, out.intent = archive, intentPin
	return out, ctx.Err()
}
