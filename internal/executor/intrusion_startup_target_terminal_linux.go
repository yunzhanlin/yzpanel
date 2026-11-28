//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"local/panel/internal/core"
)

const intrusionStartupTargetTerminalState = "target_backend_recovered"

// This is a historical record schema, not a live authorization. In particular,
// the current address list does not reconstruct original ticket float times,
// counts, or proof of uninterrupted coverage.
type intrusionStartupTargetTerminal struct {
	Format             int                            `json:"format"`
	State              string                         `json:"state"`
	Guard              []byte                         `json:"guard"`
	RecoveryJobID      string                         `json:"recovery_job_id"`
	Pending            intrusionRejoinPin             `json:"pending"`
	Archive            intrusionRejoinPin             `json:"archive"`
	Intent             intrusionRejoinPin             `json:"intent"`
	Retired            [3]intrusionRejoinPin          `json:"retired"`
	Original           [4]intrusionRejoinPin          `json:"original"`
	Manager            intrusionRejoinManagerIdentity `json:"manager"`
	Generation         uint32                         `json:"generation"`
	ActiveAddresses    []string                       `json:"active_addresses"`
	TargetPresent      bool                           `json:"target_present"`
	TargetPolicySHA256 string                         `json:"target_policy_sha256"`
	RulesetSHA256      string                         `json:"ruleset_sha256"`
	DirectorySHA256    string                         `json:"directory_sha256"`
	FinishedAt         string                         `json:"finished_at"`
	CurrentTickets     string                         `json:"current_tickets,omitempty"`
}

// An unpersisted, fully cross-linked candidate. It cannot enter the old
// close/recovery publisher. Format 3 has its separate controlled durable
// publisher; neither preparation nor publication closes pending/fence, and
// ordinary closed-history admission remains unchanged.
type intrusionStartupTargetTerminalCandidate struct {
	record intrusionStartupTargetTerminal
	raw    []byte
}

func decodeIntrusionStartupTargetTerminal(raw []byte, id string) (t intrusionStartupTargetTerminal, g intrusionBackendGuard, err error) {
	bad := errors.New("目标启动终态缺完整独立目标记录")
	if !core.ValidID(id) || len(raw) == 0 || len(raw) > intrusionBackendArmBytes || !intrusionStartupRestartCanonical(raw, &t) ||
		(t.Format != 2 && t.Format != 3) || t.State != intrusionStartupTargetTerminalState || !core.ValidID(t.RecoveryJobID) ||
		!hardeningCanonicalTime(t.FinishedAt) || t.ActiveAddresses == nil || len(t.ActiveAddresses) > 512 {
		return t, g, bad
	}
	g, err = intrusionBackendGuardDecode(t.Guard)
	if err != nil || g.ID != id || g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil ||
		!intrusionStartupTargetTerminalVersion(t, g) || t.RecoveryJobID == id || t.RecoveryJobID == g.Attempt || t.FinishedAt < g.StartedAt ||
		t.Pending.Label != intrusionPendingName || t.Pending.SHA256 != hardeningJournalDigest(t.Guard) || t.Pending.Size != int64(len(t.Guard)) ||
		t.Archive.Label != intrusionBackendOperationName(g)+".json" || t.Intent.Label != intrusionStartupRetirementIntentLeaf ||
		t.Generation <= g.Protection.BeforeGeneration || t.Generation >= ^uint32(0)-1 ||
		!intrusionBackendDigestValid(t.RulesetSHA256) || !intrusionBackendDigestValid(t.DirectorySHA256) {
		return t, g, errors.Join(bad, err)
	}
	var current intrusionBackendObservation
	current.Legacy.PID, current.Legacy.ProcessStart = t.Manager.PID, t.Manager.Start
	if !intrusionRejoinManagerValid(t.Manager, current) || t.Manager.ControlGroup != g.Startup.Manager.ControlGroup ||
		t.Manager.InvocationID == g.Startup.Manager.InvocationID {
		return t, g, bad
	}
	for _, p := range append([]intrusionRejoinPin{t.Pending, t.Archive, t.Intent}, t.Original[:]...) {
		if !p.Exists || p.Mode != 0600 || p.UID != 0 || p.GID != 0 || p.Device == 0 || p.Inode == 0 ||
			p.Size < 1 || p.Modified <= 0 || p.Changed <= 0 || !intrusionBackendDigestValid(p.SHA256) {
			return t, g, bad
		}
	}
	for i, p := range t.Retired {
		if p.Label != intrusionStartupArchiveRoots[i]+"/" || !p.Exists || p.Mode != uint32(os.ModeDir|0700) ||
			p.UID != 0 || p.GID != 0 || p.Device == 0 || p.Inode == 0 || p.Modified <= 0 || p.Changed <= 0 || p.SHA256 != "" {
			return t, g, bad
		}
	}
	if t.TargetPresent {
		if !intrusionBackendDigestValid(t.TargetPolicySHA256) {
			return t, g, bad
		}
	} else if len(t.ActiveAddresses) != 0 || t.TargetPolicySHA256 != "" {
		return t, g, bad
	}
	var previous netip.Addr
	for _, raw := range t.ActiveAddresses {
		a, e := netip.ParseAddr(raw)
		if e != nil || a.String() != raw || a.Zone() != "" || a.Is4In6() || previous.IsValid() && previous.Compare(a) >= 0 {
			return t, g, bad
		}
		previous = a
	}
	return t, g, nil
}

// Pure, bounded historical graph validation. No service command, socket,
// archived Python, current clock, or ticket replay is consulted here. This is
// intentionally separate from the ordinary closed-history admission.
func qualifyIntrusionStartupTargetTerminalHistory(v intrusionBackendHistoryImage, raw []byte, id string) (out intrusionStartupTargetTerminalCandidate, err error) {
	return qualifyIntrusionStartupTargetTerminalHistoryWithAllowed(v, raw, id, nil)
}

func qualifyIntrusionStartupTargetTerminalHistoryWithAllowed(v intrusionBackendHistoryImage, raw []byte, id string, validated map[string]bool) (out intrusionStartupTargetTerminalCandidate, err error) {
	bad := errors.New("目标启动终态与原归档、原退役或观察历史不闭合")
	t, g, err := decodeIntrusionStartupTargetTerminal(raw, id)
	if err != nil {
		return out, err
	}
	op := intrusionBackendOperationName(g)
	if name := intrusionBackendTerminals + "/" + id + ".json"; v.Pins[name].Exists || len(v.Data[name]) != 0 {
		return out, bad
	}
	archiveName := intrusionStartupArchiveDirectory + "/" + t.Archive.Label
	a, err := decodeIntrusionStartupTargetArchiveProtocol(v.Data[archiveName])
	archivePin := v.Pins[archiveName]
	archivePin.Label = t.Archive.Label
	if err != nil || archivePin != t.Archive || !bytes.Equal(a.Guard, t.Guard) {
		return out, errors.Join(bad, err)
	}
	archive := intrusionStartupProtocolTargetArchive{a, t.Archive}
	retired := intrusionStartupRetiredDirectory + "/" + op + "/"
	intentName := retired + intrusionStartupRetirementIntentLeaf
	intentPin := v.Pins[intentName]
	intentPin.Label = t.Intent.Label
	var intent intrusionStartupTargetRetirementIntent
	if intentPin != t.Intent || !intrusionStartupRestartCanonical(v.Data[intentName], &intent) || !intrusionStartupTargetRetirementVersion(g, intent) || intent.ID != id || intent.Attempt != g.Attempt ||
		intent.GuardSHA256 != t.Pending.SHA256 || intent.Archive != t.Archive || !hardeningCanonicalTime(intent.At) ||
		intent.At < g.StartedAt || t.FinishedAt < intent.At || t.Generation < intent.FirstGeneration {
		return out, bad
	}
	if err = qualifyIntrusionStartupRetirementIntentEvidence(g, archive, intent); err != nil {
		return out, err
	}
	health := intrusionStartupLaterTargetHealth{Manager: t.Manager, Generation: t.Generation, ActiveAddresses: t.ActiveAddresses, TargetPresent: t.TargetPresent, TargetPolicySHA256: t.TargetPolicySHA256, RulesetSHA256: t.RulesetSHA256, DirectorySHA256: t.DirectorySHA256, Archive: t.Archive, Factory: a.Factory}
	if t.Format == 2 {
		if err = qualifyIntrusionStartupTargetRetirementHealth(g, t.Guard, archive, health); err != nil {
			return out, err
		}
	} else if err = qualifyIntrusionStartupCurrentTargetTerminalEvidence(t, g, archive, intent, health); err != nil {
		return out, err
	}

	allowed := map[string]bool{archiveName: true, intentName: true}
	original := intrusionStartupTerminalOriginalPaths(op)
	for i, name := range original {
		if v.Pins[name] != t.Original[i] {
			return out, bad
		}
		body := t.Guard
		if i != 0 {
			body = a.Witnesses[[]string{"arm.json", "fence.json", "observation.json"}[i-1]]
		}
		if !bytes.Equal(body, v.Data[name]) || hardeningJournalDigest(body) != t.Original[i].SHA256 {
			return out, bad
		}
		allowed[name] = true
	}
	for _, name := range []string{retired, intrusionBackendOperations + "/" + op + "/", intrusionBackendRecoveryDirectory + "/" + op + "/"} {
		p := v.Pins[name]
		if !p.Exists || p.Mode != uint32(os.ModeDir|0700) || p.UID != 0 || p.GID != 0 || p.Device == 0 || p.Inode == 0 {
			return out, bad
		}
		allowed[name] = true
	}
	for _, original := range a.Startup.Entries {
		label := original.Label
		body, file := a.Startup.Files[label]
		name := retired + label
		if !file {
			name += "/"
		} else if !bytes.Equal(v.Data[name], body) {
			return out, bad
		}
		actual := v.Pins[name]
		if i := slices.Index(intrusionStartupArchiveRoots[:], label); i >= 0 {
			p := actual
			p.Label = label + "/"
			if p != t.Retired[i] {
				return out, bad
			}
			actual.Changed = original.Changed
		}
		actual.Label = label
		if actual != original {
			return out, bad
		}
		allowed[name] = true
	}
	terminalName := intrusionStartupTerminals + "/" + id + ".json"
	if p := v.Pins[terminalName]; p.Exists {
		if p.Mode != 0600 || p.UID != 0 || p.GID != 0 || p.Device == 0 || p.Inode == 0 ||
			p.Size != int64(len(raw)) || p.SHA256 != hardeningJournalDigest(raw) || !bytes.Equal(v.Data[terminalName], raw) {
			return out, bad
		}
		allowed[terminalName] = true
	} else if _, present := v.Data[terminalName]; present {
		return out, bad
	}
	// Unrelated operations are checked by their own closed-history protocol;
	// unknown entries within THIS operation cannot be hidden in an envelope.
	for name, pin := range v.Pins {
		if !pin.Exists {
			continue
		}
		owned := name == archiveName || name == terminalName
		for _, prefix := range []string{retired, intrusionBackendOperations + "/" + op + "/", intrusionBackendRecoveryDirectory + "/" + op + "/"} {
			owned = owned || strings.HasPrefix(name, prefix)
		}
		if owned && !allowed[name] {
			return out, bad
		}
	}
	for name := range v.Data {
		for _, prefix := range []string{retired, intrusionBackendOperations + "/" + op + "/", intrusionBackendRecoveryDirectory + "/" + op + "/"} {
			if strings.HasPrefix(name, prefix) && (!allowed[name] || !v.Pins[name].Exists) {
				return out, bad
			}
		}
	}
	for name := range allowed {
		if validated != nil {
			validated[name] = true
		}
	}
	return intrusionStartupTargetTerminalCandidate{t, bytes.Clone(raw)}, nil
}

// Prepares bytes only; no terminal is published and no pending/fence is
// removed. A future commit still needs its separate live continuity and final
// closure protocol, not just these historical manager/address fields.
func (s *Service) prepareIntrusionStartupTargetTerminal(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, recovery string, retired intrusionStartupRetiredTargetArchive) (intrusionStartupTargetTerminalCandidate, error) {
	if intrusionStartupTicketProfile(g.Startup) != nil {
		return intrusionStartupTargetTerminalCandidate{}, errors.New("终态缺已知启动能力")
	}
	if g.Startup.TicketMetadata == 1 {
		return s.prepareIntrusionStartupCurrentTargetTerminalWithHealth(ctx, lock, g, guard, recovery, retired, s.observeIntrusionStartupCurrentTargetHealth)
	}
	return s.prepareIntrusionStartupTargetTerminalWithHealth(ctx, lock, g, guard, recovery, retired, s.observeIntrusionStartupLaterTargetHealth)
}

func (s *Service) prepareIntrusionStartupTargetTerminalWithHealth(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, recovery string, retired intrusionStartupRetiredTargetArchive,
	read func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupLaterTargetHealth, error),
) (out intrusionStartupTargetTerminalCandidate, err error) {
	if read == nil || intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.TicketMetadata != 0 {
		return out, errors.New("旧终态构造不能省略新精确票据")
	}
	adapter := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupTargetRetirementObservation, error) {
		h, e := read(ctx, l, g, b, a, n)
		return intrusionStartupTargetRetirementObservation{Runtime: h}, e
	}
	return s.prepareIntrusionStartupTargetTerminalWithObservation(ctx, lock, g, guard, recovery, retired, adapter)
}

func (s *Service) prepareIntrusionStartupTargetTerminalWithObservation(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, recovery string, retired intrusionStartupRetiredTargetArchive,
	read intrusionStartupTerminalObservationReader,
) (out intrusionStartupTargetTerminalCandidate, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !core.ValidID(recovery) || recovery == g.ID || recovery == g.Attempt {
		return out, errors.New("目标终态缺独立恢复身份")
	}
	observed, err := s.observeIntrusionStartupTargetTerminal(ctx, lock, g, guard, retired, read)
	if err != nil {
		return out, err
	}
	pending, one, health := observed.Pending, observed.Image, observed.Health.Runtime
	t := intrusionStartupTargetTerminal{Format: 2, State: intrusionStartupTargetTerminalState, Guard: bytes.Clone(guard), RecoveryJobID: recovery,
		Pending: pending, Archive: retired.archive.pin, Intent: retired.intent, Retired: retired.directories,
		Manager: health.Manager, Generation: health.Generation, ActiveAddresses: slices.Clone(health.ActiveAddresses),
		TargetPresent: health.TargetPresent, TargetPolicySHA256: health.TargetPolicySHA256, RulesetSHA256: health.RulesetSHA256,
		DirectorySHA256: health.DirectorySHA256, FinishedAt: core.Now()}
	if g.Startup.TicketMetadata == 1 {
		recorded := time.Now()
		t.Format = 3
		t.FinishedAt = recorded.UTC().Format(time.RFC3339)
		t.CurrentTickets, err = intrusionStartupCurrentRetirementWitness(observed.Health.Current, recorded.UnixNano())
		if err != nil {
			return out, err
		}
	}
	for i, name := range intrusionStartupTerminalOriginalPaths(intrusionBackendOperationName(g)) {
		t.Original[i] = one.Pins[name]
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return out, err
	}
	out, err = qualifyIntrusionStartupTargetTerminalHistory(one, append(raw, '\n'), g.ID)
	if err != nil {
		return out, err
	}
	if err != nil || ctx.Err() != nil {
		return intrusionStartupTargetTerminalCandidate{}, errors.Join(err, ctx.Err())
	}
	return out, nil
}

type intrusionStartupTerminalObservationReader func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupTargetRetirementObservation, error)
type intrusionStartupTargetTerminalObservation struct {
	Pending intrusionRejoinPin
	Image   intrusionBackendHistoryImage
	Health  intrusionStartupTargetRetirementObservation
}

func (s *Service) observeIntrusionStartupTargetTerminal(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, retired intrusionStartupRetiredTargetArchive, read intrusionStartupTerminalObservationReader) (out intrusionStartupTargetTerminalObservation, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if read == nil || intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.Format != 4 {
		return out, errors.New("目标终态候选缺明确独立接续身份")
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.intrusionStartupNoBackendDispatch(lock, g, guard); err != nil {
			return err
		}
		if err := s.intrusionStartupActiveFilesAbsent(); err != nil {
			return err
		}
		return s.intrusionStartupTargetArchiveCurrent(g, guard, retired.archive)
	}
	if err = check(); err != nil {
		return out, err
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return out, err
	}
	defer root.Close()
	dir, err := intrusionStartupRetirementRoot(root, g, false)
	if err != nil {
		return out, err
	}
	defer dir.Close()
	_, _, intentPin, exists, err := readIntrusionStartupTargetRetirementIntent(dir, g, guard, retired.archive)
	if err != nil || !exists || intentPin != retired.intent {
		return out, errors.Join(errors.New("目标终态候选缺原完整退役意图"), err)
	}
	locations, moved, err := intrusionStartupRetirementLocations(root, dir)
	if err != nil || moved != 3 {
		return out, errors.Join(errors.New("目标终态候选原记录尚未完整退役"), err)
	}
	if err = matchIntrusionStartupRetirement(ctx, retired.archive.image.Startup, locations, moved); err != nil {
		return out, err
	}
	for i, name := range intrusionStartupArchiveRoots {
		info, e := dir.Lstat(name)
		if e != nil {
			return out, e
		}
		pin, e := intrusionRejoinPinFor(name+"/", info, nil)
		if e != nil || pin != retired.directories[i] {
			return out, errors.Join(errors.New("目标终态候选退役原目录身份不同"), e)
		}
	}
	pendingRaw, pending, err := intrusionRejoinRead(root, intrusionPendingName, intrusionPendingName, intrusionBackendGuardBytes)
	if err != nil || !pending.Exists || !bytes.Equal(pendingRaw, guard) {
		return out, errors.Join(errors.New("目标终态候选缺原完整pending身份"), err)
	}
	one, err := s.intrusionBackendHistoryImageRead()
	if err != nil {
		return out, err
	}
	record, err := openIntrusionStartupLedger(dir, intrusionStartupProtectionDirectory, g)
	if err != nil {
		return out, err
	}
	defer record.Close()
	native, _, err := intrusionBackendOpenPrivate(record, "native", false)
	if err != nil {
		return out, err
	}
	defer native.Close()
	if err = intrusionStartupLaterTargetNativeCurrent(native, retired.archive); err != nil {
		return out, err
	}
	if err = s.intrusionStartupLaterTargetPermanentCurrent(g, retired.archive); err != nil {
		return out, err
	}
	health, err := read(ctx, lock, g, guard, retired.archive, native)
	if err != nil {
		return out, err
	}
	if err = qualifyIntrusionStartupTargetRetirementObservation(g, guard, retired.archive, health); err != nil {
		return out, err
	}
	two, err := s.intrusionBackendHistoryImageRead()
	if err != nil || !reflect.DeepEqual(one, two) {
		return out, errors.Join(errors.New("目标终态候选原完整历史在读取期间改变"), err)
	}
	if err = check(); err != nil {
		return out, err
	}
	againRaw, againPin, err := intrusionRejoinRead(root, intrusionPendingName, intrusionPendingName, intrusionBackendGuardBytes)
	if err != nil || againPin != pending || !bytes.Equal(againRaw, pendingRaw) {
		return out, errors.Join(errors.New("目标终态候选期间原pending身份改变"), err)
	}
	if err = s.intrusionStartupLaterTargetPermanentCurrent(g, retired.archive); err != nil {
		return out, err
	}
	if !s.intrusionManifestAnchorCurrent(root) {
		return out, errors.New("目标终态候选原安全根改变")
	}
	return intrusionStartupTargetTerminalObservation{pending, one, health}, ctx.Err()
}
