//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"time"

	"local/panel/internal/core"
)

func intrusionStartupTargetTerminalVersion(t intrusionStartupTargetTerminal, g intrusionBackendGuard) bool {
	if intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.Format != 4 {
		return false
	}
	if g.Startup.TicketMetadata == 0 {
		return t.Format == 2 && t.CurrentTickets == ""
	}
	return t.Format == 3 && t.CurrentTickets != ""
}

// Same incarnation or a genuinely later one in the same original service.
// Never infer process identity from historical address/ticket contents.
func intrusionStartupTerminalLifetimeFollows(first, current intrusionRejoinManagerIdentity) bool {
	if first == current {
		return true
	}
	a, e1 := strconv.ParseUint(first.Start, 10, 64)
	b, e2 := strconv.ParseUint(current.Start, 10, 64)
	return e1 == nil && e2 == nil && first.ControlGroup == current.ControlGroup && first.Unit == current.Unit && first.InvocationID != current.InvocationID && b > a
}

func qualifyIntrusionStartupCurrentTargetTerminalEvidence(t intrusionStartupTargetTerminal, g intrusionBackendGuard, a intrusionStartupProtocolTargetArchive, i intrusionStartupTargetRetirementIntent, h intrusionStartupLaterTargetHealth) error {
	if t.Format != 3 || i.Format != 3 || !intrusionStartupTerminalLifetimeFollows(i.FirstManager, t.Manager) {
		return errors.New("当前目标终态缺同一原退役生命期序列")
	}
	if err := qualifyIntrusionStartupTargetRetirementRuntime(g, t.Guard, a, h, true); err != nil {
		return err
	}
	_, first, err := qualifyIntrusionStartupCurrentWitness(g, a, i.FirstManager, i.CurrentTickets, i.At)
	if err != nil {
		return err
	}
	proof, last, err := qualifyIntrusionStartupCurrentWitness(g, a, t.Manager, t.CurrentTickets, t.FinishedAt)
	if err != nil || last.RecordedWallNS < first.RecordedWallNS || last.Samples[0].WallNS < first.RecordedWallNS || !slices.Equal(proof.Addresses, t.ActiveAddresses) {
		return errors.Join(errors.New("当前目标终态的精确票据、顺序或双栈范围不同"), err)
	}
	return nil
}

func (s *Service) prepareIntrusionStartupCurrentTargetTerminalWithHealth(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, recovery string, a intrusionStartupRetiredTargetArchive,
	read func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error),
) (intrusionStartupTargetTerminalCandidate, error) {
	if read == nil || intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.Format != 4 || g.Startup.TicketMetadata != 1 {
		return intrusionStartupTargetTerminalCandidate{}, errors.New("当前终态缺原明确票据能力")
	}
	return s.prepareIntrusionStartupTargetTerminalWithObservation(ctx, l, g, b, recovery, a, intrusionStartupCurrentTerminalReader(read))
}

func intrusionStartupCurrentTerminalReader(read func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error)) intrusionStartupTerminalObservationReader {
	return func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupTargetRetirementObservation, error) {
		h, e := read(ctx, l, g, b, a, n)
		return intrusionStartupTargetRetirementObservation{Runtime: h.Runtime, Current: &h}, e
	}
}

// A durable record only. This type cannot remove pending/fence, enter the old
// terminal publisher, or authorize normal operations through today's gate.
type intrusionStartupPublishedCurrentTargetTerminal struct {
	candidate intrusionStartupTargetTerminalCandidate
	pin       intrusionRejoinPin
}

func (s *Service) readIntrusionStartupTargetTerminal(id string) (out intrusionStartupTargetTerminalCandidate, pin intrusionRejoinPin, err error) {
	if !core.ValidID(id) {
		return out, pin, errors.New("目标终态缺原任务身份")
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return out, pin, err
	}
	defer root.Close()
	dir, _, err := intrusionBackendOpenPrivate(root, intrusionStartupTerminals, false)
	if err != nil {
		return out, pin, err
	}
	defer dir.Close()
	raw, pin, err := intrusionRejoinRead(dir, id+".json", id+".json", intrusionBackendArmBytes)
	if err != nil {
		return out, pin, err
	}
	if !pin.Exists {
		return out, pin, os.ErrNotExist
	}
	t, _, err := decodeIntrusionStartupTargetTerminal(raw, id)
	if err != nil || !s.intrusionManifestAnchorCurrent(root) {
		return out, pin, errors.Join(errors.New("目标终态格式或固定根不符"), err)
	}
	return intrusionStartupTargetTerminalCandidate{t, bytes.Clone(raw)}, pin, nil
}

func qualifyIntrusionStartupCurrentPublication(g intrusionBackendGuard, b []byte, a intrusionStartupRetiredTargetArchive, t intrusionStartupTargetTerminalCandidate, current intrusionStartupTargetTerminalObservation) error {
	r := t.record
	if r.Format != 3 || !bytes.Equal(r.Guard, b) || r.Pending != current.Pending || r.Archive != a.archive.pin || r.Intent != a.intent || r.Retired != a.directories {
		return errors.New("目标持久终态与原guard、退役或pending不符")
	}
	if _, err := qualifyIntrusionStartupTargetTerminalHistory(current.Image, t.raw, g.ID); err != nil {
		return err
	}
	if err := qualifyIntrusionStartupTargetRetirementObservation(g, b, a.archive, current.Health); err != nil {
		return err
	}
	h := current.Health.Runtime
	if !intrusionStartupTerminalLifetimeFollows(r.Manager, h.Manager) || h.Generation < r.Generation {
		return errors.New("持久终态后的当前服务生命期或内核代次回退")
	}
	_, recorded, err := qualifyIntrusionStartupCurrentWitness(g, a.archive, r.Manager, r.CurrentTickets, r.FinishedAt)
	if err != nil {
		return err
	}
	for _, o := range current.Health.Current.tickets {
		if o.metadata.WallNS < recorded.RecordedWallNS {
			return errors.New("持久终态后未取得新的当前票据观察")
		}
	}
	return nil
}

func (s *Service) publishIntrusionStartupCurrentTargetTerminal(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, recovery string, a intrusionStartupRetiredTargetArchive) (intrusionStartupPublishedCurrentTargetTerminal, error) {
	return s.publishIntrusionStartupCurrentTargetTerminalWithHealth(ctx, l, g, b, recovery, a, s.observeIntrusionStartupCurrentTargetHealth)
}

// Only this package's component tests can supply a read adapter. The fixed
// Root entry always runs the complete real process/native/current reader.
func (s *Service) publishIntrusionStartupCurrentTargetTerminalWithHealth(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, recovery string, a intrusionStartupRetiredTargetArchive,
	read func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error),
) (out intrusionStartupPublishedCurrentTargetTerminal, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if read == nil || intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.Format != 4 || g.Startup.TicketMetadata != 1 || !core.ValidID(recovery) || recovery == g.ID || recovery == g.Attempt {
		return out, errors.New("当前终态发布缺原明确能力和独立接续身份")
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return out, err
	}
	defer root.Close()
	reader := intrusionStartupCurrentTerminalReader(read)
	stored, pin, err := s.readIntrusionStartupTargetTerminal(g.ID)
	if errors.Is(err, os.ErrNotExist) {
		stored, err = s.prepareIntrusionStartupCurrentTargetTerminalWithHealth(ctx, l, g, b, recovery, a, read)
		if err != nil {
			return out, err
		}
		dir, _, e := intrusionBackendOpenPrivate(root, intrusionStartupTerminals, true)
		if e != nil {
			return out, e
		}
		defer dir.Close()
		f, e := dir.Open(".")
		if e != nil {
			return out, e
		}
		names, e := f.Readdirnames(intrusionStartupArchiveCount)
		f.Close()
		if e != nil && !errors.Is(e, io.EOF) || len(names) >= intrusionStartupArchiveCount {
			return out, errors.New("目标终态库存已满或未知")
		}
		before := func(ctx context.Context) error {
			fresh, e := s.observeIntrusionStartupTargetTerminal(ctx, l, g, b, a, reader)
			if e != nil {
				return e
			}
			return qualifyIntrusionStartupCurrentPublication(g, b, a, stored, fresh)
		}
		if err = linkIntrusionStartupRecord(ctx, dir, g.ID+".json", stored.raw, before); err != nil {
			return out, err
		}
		actual, actualPin, e := s.readIntrusionStartupTargetTerminal(g.ID)
		if e != nil || !bytes.Equal(actual.raw, stored.raw) {
			return out, errors.Join(errors.New("目标终态发布后不能读回确切原件"), e)
		}
		stored, pin = actual, actualPin
	} else if err != nil {
		return out, err
	}
	// Existing publication is never rewritten. Syncing its directory can finish
	// a prior unknown post-link outcome without renewing any historical field.
	dir, _, err := intrusionBackendOpenPrivate(root, intrusionStartupTerminals, false)
	if err != nil {
		return out, err
	}
	defer dir.Close()
	if err = hardeningJournalSync(dir); err != nil {
		return out, err
	}
	fresh, err := s.observeIntrusionStartupTargetTerminal(ctx, l, g, b, a, reader)
	if err != nil {
		return out, err
	}
	if err = qualifyIntrusionStartupCurrentPublication(g, b, a, stored, fresh); err != nil {
		return out, err
	}
	again, againPin, err := s.readIntrusionStartupTargetTerminal(g.ID)
	if err != nil || againPin != pin || !bytes.Equal(again.raw, stored.raw) || !s.intrusionManifestAnchorCurrent(root) {
		return out, errors.Join(errors.New("目标终态当前核验期间原件或根改变"), err)
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	return intrusionStartupPublishedCurrentTargetTerminal{stored, pin}, nil
}
