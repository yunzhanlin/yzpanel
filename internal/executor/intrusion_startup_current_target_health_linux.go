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

// Distinct from the successor-only proof and old finite handoff evidence.
// It never grants retirement, writes, a renewed lease or guard closure.
type intrusionStartupCurrentTargetHealth struct {
	Runtime                          intrusionStartupLaterTargetHealth
	OriginalRecipient                bool
	TicketSHA256                     [2]string
	OriginalMatched, OriginalExpired int
	tickets                          [2]intrusionCurrentTicketObservation
}

type intrusionStartupCurrentTicketPairProof struct {
	Addresses        []string
	SHA256           [2]string
	Matched, Expired int
}

// Bounded read-only historical validation of the exact first observation;
// no current authority or new lease comes from a persisted witness.
func qualifyIntrusionStartupCurrentTicketPair(g intrusionBackendGuard, archive intrusionStartupProtocolTargetArchive,
	manager intrusionRejoinManagerIdentity, tickets [2]intrusionCurrentTicketObservation,
) (out intrusionStartupCurrentTicketPairProof, err error) {
	if intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.Format != 4 || g.Startup.TicketMetadata != 1 || g.Protection == nil {
		return out, errors.New("精确票据对缺原显式能力")
	}
	var matched, expired int
	for i := range tickets {
		m := tickets[i].metadata
		raw, e := json.Marshal(m)
		if e != nil {
			return out, e
		}
		// Revalidate even private component values; an empty/partial typed value
		// must not be accepted as a successful query. Real reads also bracket the
		// four-second window with local wall/boottime before and after the GET.
		_, e = decodeIntrusionCurrentTicketMetadata(raw, m.Nonce, manager, g.Startup.BootID, g.Protection.NetNS,
			intrusionCurrentTicketWindow{m.WallNS, m.WallNS, m.Boottime, m.Boottime})
		if e != nil {
			return out, e
		}
		if i == 1 {
			old := tickets[0].metadata
			if m.Nonce == old.Nonce || m.WallNS < old.WallNS || m.Boottime < old.Boottime ||
				m.WallNS-old.WallNS > int64(30*time.Second) || m.Boottime-old.Boottime > int64(30*time.Second) ||
				!reflect.DeepEqual(m.Rows, old.Rows) {
				return out, errors.New("当前目标两次票据挑战、观察顺序或精确对象改变")
			}
		}
		addresses := make([]string, 0, len(m.Rows))
		for _, row := range m.Rows {
			if !row.Banned {
				return out, errors.New("当前目标含尚未实施的票据")
			}
			if row.Duration != -1 {
				end, e := intrusionStartupTicketEndNS(row.End)
				if e != nil || end <= uint64(m.WallNS) {
					return out, errors.New("当前目标票据已到期但尚未撤回")
				}
			}
			addresses = append(addresses, row.IP)
		}
		out.Addresses = addresses
		count, gone, e := compareIntrusionCurrentOriginalTickets(tickets[i], archive.image.Ledger.Capsule)
		if e != nil {
			return out, e
		}
		if i == 1 && (count != matched || gone != expired) {
			return out, errors.New("当前成对观察跨越原票据到期边界")
		}
		matched, expired = count, gone
		out.SHA256[i] = hardeningJournalDigest(raw)
	}
	out.Matched, out.Expired = matched, expired
	return out, nil
}

func qualifyIntrusionStartupCurrentTargetPair(g intrusionBackendGuard, guard []byte, archive intrusionStartupProtocolTargetArchive,
	a, b intrusionStartupLaterTargetSample, tickets [2]intrusionCurrentTicketObservation, generation uint32,
) (out intrusionStartupCurrentTargetHealth, err error) {
	rawArchive, err := json.Marshal(archive.image)
	if err != nil {
		return out, err
	}
	if _, err = decodeIntrusionStartupTargetArchiveProtocol(append(rawArchive, '\n')); err != nil {
		return out, err
	}
	runtime, err := qualifyIntrusionStartupPermanentTargetPair(g, guard, archive, a, b, generation, true)
	if err != nil {
		return out, err
	}
	later, err := intrusionStartupSteadyLifetime(runtime.Manager, archive.image.Ledger)
	if err != nil {
		return out, err
	}
	proof, err := qualifyIntrusionStartupCurrentTicketPair(g, archive, runtime.Manager, tickets)
	if err != nil {
		return out, err
	}
	if !slices.Equal(runtime.ActiveAddresses, proof.Addresses) {
		return out, errors.New("当前精确票据与双栈内核范围不同")
	}
	out.TicketSHA256 = proof.SHA256
	out.tickets = tickets
	out.Runtime, out.OriginalRecipient = runtime, !later
	out.OriginalMatched, out.OriginalExpired = proof.Matched, proof.Expired
	return out, nil
}

func (s *Service) observeIntrusionStartupCurrentTargetHealth(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte,
	archive intrusionStartupProtocolTargetArchive, native *os.Root,
) (out intrusionStartupCurrentTargetHealth, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var tickets [2]intrusionCurrentTicketObservation
	samples, err := s.readIntrusionStartupPermanentTargetSamples(ctx, lock, g, guard, archive, native, &tickets)
	if err != nil {
		return out, err
	}
	out, err = qualifyIntrusionStartupCurrentTargetPair(g, guard, archive, samples.First, samples.Second, tickets, samples.Generation)
	if err != nil || ctx.Err() != nil {
		return intrusionStartupCurrentTargetHealth{}, errors.Join(err, ctx.Err())
	}
	return out, nil
}
