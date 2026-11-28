//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"time"
)

const intrusionStartupCurrentRetirementKind = "retire-current-target-startup-evidence-v1"
const intrusionStartupCurrentRetirementBytes = 384 << 10

type intrusionStartupTargetRetirementObservation struct {
	Runtime intrusionStartupLaterTargetHealth
	Current *intrusionStartupCurrentTargetHealth
}

type intrusionStartupCurrentRetirementTickets struct {
	RecordedWallNS int64                             `json:"recorded_wall_ns"`
	Format         int                               `json:"format"`
	Samples        [2]intrusionCurrentTicketMetadata `json:"samples"`
}

func intrusionStartupTargetRetirementVersion(g intrusionBackendGuard, i intrusionStartupTargetRetirementIntent) bool {
	if intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.Format != 4 {
		return false
	}
	if g.Startup.TicketMetadata == 0 {
		return i.Format == 2 && i.Kind == intrusionStartupTargetRetirementKind && i.CurrentTickets == ""
	}
	return i.Format == 3 && i.Kind == intrusionStartupCurrentRetirementKind && i.CurrentTickets != ""
}

func intrusionStartupCurrentRetirementWitness(h *intrusionStartupCurrentTargetHealth, recordedWallNS int64) (string, error) {
	if h == nil {
		return "", errors.New("当前退役缺完整当前票据观察")
	}
	v := intrusionStartupCurrentRetirementTickets{Format: 1, RecordedWallNS: recordedWallNS}
	for i := range v.Samples {
		v.Samples[i] = h.tickets[i].metadata
	}
	raw, err := json.Marshal(v)
	if err != nil || len(raw) > 300<<10 {
		return "", errors.Join(errors.New("当前退役票据证明超过固定上限"), err)
	}
	return string(append(raw, '\n')), nil
}

// A sealed first observation is an immutable historical fact. This never
// refreshes its time, accepts it as current health, or authorizes a move.
func qualifyIntrusionStartupRetirementIntentEvidence(g intrusionBackendGuard, a intrusionStartupProtocolTargetArchive, i intrusionStartupTargetRetirementIntent) error {
	if !intrusionStartupTargetRetirementVersion(g, i) {
		return errors.New("退役格式与原能力不同，未降级或接管")
	}
	if i.Format == 2 {
		return qualifyIntrusionStartupTargetRetirementManager(g, a, i.FirstManager, i.FirstGeneration)
	}
	if err := qualifyIntrusionStartupTargetRetirementScope(g, a, i.FirstManager, i.FirstGeneration, true); err != nil {
		return err
	}
	_, _, err := qualifyIntrusionStartupCurrentWitness(g, a, i.FirstManager, i.CurrentTickets, i.At)
	return err
}

// Canonical nanoseconds are mapped back to the exact recorded UTC second;
// parsing a far-future RFC3339 year through UnixNano must not wrap into a
// different era. This is historical validation, never a fresh read grant.
func qualifyIntrusionStartupCurrentWitness(g intrusionBackendGuard, a intrusionStartupProtocolTargetArchive, manager intrusionRejoinManagerIdentity, raw, at string) (proof intrusionStartupCurrentTicketPairProof, v intrusionStartupCurrentRetirementTickets, err error) {
	if len(raw) > 300<<10 || !intrusionStartupRestartCanonical([]byte(raw), &v) || v.Format != 1 || v.RecordedWallNS <= 0 || !hardeningCanonicalTime(at) || time.Unix(0, v.RecordedWallNS).UTC().Format(time.RFC3339) != at {
		return proof, v, errors.New("当前票据证明或确切记录秒钟不合法")
	}
	var observations [2]intrusionCurrentTicketObservation
	for n := range observations {
		if v.Samples[n].WallNS > v.RecordedWallNS || v.RecordedWallNS-v.Samples[n].WallNS > int64(30*time.Second) {
			return proof, v, errors.New("当前票据不在原记录的完整观察窗口")
		}
		observations[n] = intrusionCurrentTicketObservation{v.Samples[n]}
	}
	proof, err = qualifyIntrusionStartupCurrentTicketPair(g, a, manager, observations)
	return proof, v, err
}

func qualifyIntrusionStartupTargetRetirementObservation(g intrusionBackendGuard, guard []byte, a intrusionStartupProtocolTargetArchive, h intrusionStartupTargetRetirementObservation) error {
	if intrusionStartupTicketProfile(g.Startup) != nil {
		return errors.New("退役观察缺已知能力")
	}
	if g.Startup.TicketMetadata == 0 {
		if h.Current != nil {
			return errors.New("旧计划不能接管新观察")
		}
		return qualifyIntrusionStartupTargetRetirementHealth(g, guard, a, h.Runtime)
	}
	if h.Current == nil || !reflect.DeepEqual(h.Current.Runtime, h.Runtime) {
		return errors.New("当前退役不能只取旧运行摘要")
	}
	if err := qualifyIntrusionStartupTargetRetirementRuntime(g, guard, a, h.Runtime, true); err != nil {
		return err
	}
	proof, err := qualifyIntrusionStartupCurrentTicketPair(g, a, h.Runtime.Manager, h.Current.tickets)
	if err != nil {
		return err
	}
	nowBoot, err := intrusionCurrentClock()
	if err != nil {
		return err
	}
	nowWall := time.Now().UnixNano()
	for _, o := range h.Current.tickets {
		m := o.metadata
		if m.WallNS > nowWall || m.Boottime > nowBoot || nowWall-m.WallNS > int64(30*time.Second) || nowBoot-m.Boottime > int64(30*time.Second) {
			return errors.New("当前退役观察不是本次完整读取，未采用缓存或未来时钟")
		}
	}
	later, err := intrusionStartupSteadyLifetime(h.Runtime.Manager, a.image.Ledger)
	if err != nil || h.Current.OriginalRecipient == later || proof.SHA256 != h.Current.TicketSHA256 || proof.Matched != h.Current.OriginalMatched || proof.Expired != h.Current.OriginalExpired || !slices.Equal(proof.Addresses, h.Runtime.ActiveAddresses) {
		return errors.Join(errors.New("当前退役的确切票据、身份、原期限或内核范围改变"), err)
	}
	return nil
}

// The service entry dispatches here only from the explicitly sealed profile.
// No public RPC/configuration supplies the component callback.
func (s *Service) retireIntrusionStartupCurrentTargetArchiveWithHealth(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, a intrusionStartupProtocolTargetArchive,
	read func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error),
) (intrusionStartupRetiredTargetArchive, error) {
	if read == nil || intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.Format != 4 || g.Startup.TicketMetadata != 1 {
		return intrusionStartupRetiredTargetArchive{}, errors.New("当前退役缺原显式能力和固定读取器")
	}
	adapter := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupTargetRetirementObservation, error) {
		h, err := read(ctx, l, g, b, a, n)
		return intrusionStartupTargetRetirementObservation{Runtime: h.Runtime, Current: &h}, err
	}
	return s.retireIntrusionStartupTargetArchiveWithObservation(ctx, lock, g, guard, a, adapter)
}
