//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"reflect"
	"testing"
	"time"

	"local/panel/internal/core"
)

type intrusionCurrentTerminalFixtureState struct {
	c       *intrusionStartupFileControl
	retired intrusionStartupRetiredTargetArchive
	read    intrusionCurrentRetirementReader
	first   intrusionStartupTargetTerminalCandidate
	image   intrusionBackendHistoryImage
}

// Real original private files/moves; service/ticket/native snapshots are
// constructed. No host service, socket, SSH authentication or rule mutation.
func intrusionCurrentTerminalFixture(t *testing.T, original bool) intrusionCurrentTerminalFixtureState {
	t.Helper()
	c, a, staticRead := intrusionCurrentRetirementFixture(t, original)
	// All runtime/native data in this adapter is constructed. Stamp its NEW
	// simulated reply only after static private-file qualification, instead of
	// presenting the time from before that work as a real query observation.
	// The product reader/checks and four-/thirty-second bounds are unchanged.
	read := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		h, e := staticRead(ctx, l, g, b, a, n)
		if e != nil {
			return h, e
		}
		for i := range h.tickets {
			h.tickets[i].metadata.Nonce = core.ID()
			h.tickets[i].metadata.WallNS = time.Now().UnixNano()
			boot, e := intrusionCurrentClock()
			if e != nil {
				return h, e
			}
			h.tickets[i].metadata.Boottime = boot
		}
		proof, e := qualifyIntrusionStartupCurrentTicketPair(g, a, h.Runtime.Manager, h.tickets)
		if e != nil {
			return h, e
		}
		h.TicketSHA256, h.OriginalMatched, h.OriginalExpired = proof.SHA256, proof.Matched, proof.Expired
		return h, nil
	}
	retired, err := c.s.retireIntrusionStartupCurrentTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, read)
	if err != nil {
		t.Fatal("fixture retirement", err)
	}
	first, err := c.s.prepareIntrusionStartupCurrentTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), retired, read)
	if err != nil {
		t.Fatal("fixture preparation", err)
	}
	image, err := c.s.intrusionBackendHistoryImageRead()
	if err != nil {
		t.Fatal(err)
	}
	return intrusionCurrentTerminalFixtureState{c, retired, read, first, image}
}

func TestIntrusionCurrentTerminalCandidateOriginalAndSuccessor(t *testing.T) {
	for _, original := range []bool{true, false} {
		name := "successor"
		if original {
			name = "original"
		}
		t.Run(name, func(t *testing.T) {
			f := intrusionCurrentTerminalFixture(t, original)
			c := f.c
			before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
			candidate, err := c.s.prepareIntrusionStartupCurrentTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), f.retired, f.read)
			if err != nil || candidate.record.Format != 3 || candidate.record.CurrentTickets == "" || len(candidate.record.ActiveAddresses) != 2 {
				t.Fatal("new candidate", err)
			}
			got, g, err := decodeIntrusionStartupTargetTerminal(candidate.raw, c.g.ID)
			if err != nil || !reflect.DeepEqual(g, c.g) || !reflect.DeepEqual(got, candidate.record) {
				t.Fatal(err)
			}
			allowed := map[string]bool{}
			if _, err = qualifyIntrusionStartupTargetTerminalHistoryWithAllowed(f.image, candidate.raw, c.g.ID, allowed); err != nil || len(allowed) < 20 {
				t.Fatal("complete graph not qualified", len(allowed), err)
			}
			if _, _, err = intrusionStartupTerminalDecode(candidate.raw, c.g.ID); err == nil {
				t.Fatal("legacy schema adopted current record")
			}
			calls := 0
			old := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupLaterTargetHealth, error) {
				calls++
				return intrusionStartupLaterTargetHealth{}, nil
			}
			if _, err = c.s.prepareIntrusionStartupTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), f.retired, old); err == nil || calls != 0 {
				t.Fatal("current proof bypassed")
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
				t.Fatal("preparation changed evidence")
			}
		})
	}
}

func TestIntrusionCurrentTerminalRejectsResealedMixedWitness(t *testing.T) {
	f := intrusionCurrentTerminalFixture(t, true)
	c := f.c
	for _, kind := range []string{"format2", "missing", "partial", "duplicate-challenge", "process", "one-count", "one-end", "before-first", "future-era", "first-missing", "first-era", "manager-conflict", "generation", "unknown-retired", "old-terminal"} {
		t.Run(kind, func(t *testing.T) {
			var r intrusionStartupTargetTerminal
			json.Unmarshal(f.first.raw, &r)
			v := intrusionBackendHistoryImage{maps.Clone(f.image.Pins), maps.Clone(f.image.Data)}
			op := intrusionBackendOperationName(c.g)
			intentName := intrusionStartupRetiredDirectory + "/" + op + "/" + intrusionStartupRetirementIntentLeaf
			var i intrusionStartupTargetRetirementIntent
			json.Unmarshal(v.Data[intentName], &i)
			var last, first intrusionStartupCurrentRetirementTickets
			json.Unmarshal([]byte(r.CurrentTickets), &last)
			json.Unmarshal([]byte(i.CurrentTickets), &first)
			editLast, editFirst := false, false
			put := func(name string, raw []byte) {
				pin := v.Pins[name]
				pin.Size, pin.SHA256 = int64(len(raw)), hardeningJournalDigest(raw)
				v.Pins[name], v.Data[name] = pin, raw
			}
			switch kind {
			case "format2":
				r.Format = 2
			case "missing":
				r.CurrentTickets = ""
			case "partial":
				r.CurrentTickets = "{partial"
			case "duplicate-challenge":
				last.Samples[1].Nonce = last.Samples[0].Nonce
				editLast = true
			case "process":
				last.Samples[1].PID++
				editLast = true
			case "one-count":
				last.Samples[1].Rows[0].Count++
				editLast = true
			case "one-end":
				last.Samples[1].Rows[0].Start += 0.125
				last.Samples[1].Rows[0].End += 0.125
				editLast = true
			case "before-first":
				last.Samples[0].WallNS = first.RecordedWallNS - 1
				last.Samples[1].WallNS = first.RecordedWallNS
				editLast = true
			case "future-era":
				r.FinishedAt = "9999-01-01T00:00:00Z"
			case "first-missing":
				i.CurrentTickets = ""
				editFirst = true
			case "first-era":
				i.At = "9999-01-01T00:00:00Z"
				editFirst = true
			case "manager-conflict":
				r.Manager.Start = "1"
			case "generation":
				r.Generation = i.FirstGeneration - 1
			case "unknown-retired":
				name := intrusionStartupRetiredDirectory + "/" + op + "/foreign.json"
				pin := r.Original[0]
				pin.Label = name
				v.Pins[name] = pin
				put(name, []byte("{}\n"))
			case "old-terminal":
				name := intrusionBackendTerminals + "/" + c.g.ID + ".json"
				v.Pins[name] = r.Original[0]
			default:
				t.Fatal("unknown fixture", kind)
			}
			if editLast {
				raw, _ := json.Marshal(last)
				r.CurrentTickets = string(append(raw, '\n'))
			}
			if editFirst {
				raw, _ := json.Marshal(i)
				put(intentName, append(raw, '\n'))
				r.Intent = v.Pins[intentName]
				r.Intent.Label = intrusionStartupRetirementIntentLeaf
			}
			raw, _ := json.Marshal(r)
			allowed := map[string]bool{}
			if _, err := qualifyIntrusionStartupTargetTerminalHistoryWithAllowed(v, append(raw, '\n'), c.g.ID, allowed); err == nil || len(allowed) != 0 {
				t.Fatal("mixed graph adopted or partial allowlist leaked", kind, err)
			}
		})
	}
}

func TestIntrusionCurrentTerminalPublicationAndImmutableResume(t *testing.T) {
	f := intrusionCurrentTerminalFixture(t, true)
	c := f.c
	calls := 0
	read := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		calls++
		return f.read(ctx, l, g, b, a, n)
	}
	first, err := c.s.publishIntrusionStartupCurrentTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), f.retired, read)
	if err != nil || !first.pin.Exists || calls < 3 {
		t.Fatal("durable publication", calls, err)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	previous := calls
	second, err := c.s.publishIntrusionStartupCurrentTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), f.retired, read)
	if err != nil || calls <= previous || second.pin != first.pin || !bytes.Equal(first.candidate.raw, second.candidate.raw) {
		t.Fatal("resume rewrote original recovery/time or reused prior health", err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("read-only resume rewrote inode or bytes")
	}
	image, err := c.s.intrusionBackendHistoryImageRead()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = qualifyIntrusionStartupTargetTerminalHistory(image, first.candidate.raw, c.g.ID); err != nil {
		t.Fatal(err)
	}
	if err = intrusionBackendHistoryValidate(image); err == nil {
		t.Fatal("published terminal without closure authorization/receipt opened history")
	}
	if err = c.s.intrusionPendingAdmission(); err == nil {
		t.Fatal("published history opened the pending latch")
	}

	if _, _, err = c.s.intrusionStartupTerminalRead(c.g.ID); err == nil {
		t.Fatal("legacy reader adopted current terminal")
	}
	guard, err := c.s.intrusionBackendGuardRawPending()
	if err != nil || !bytes.Equal(guard, c.guard) {
		t.Fatal("publication closed guard", err)
	}
}

func TestIntrusionCurrentTerminalPostLinkUnknownResumesOriginal(t *testing.T) {
	f := intrusionCurrentTerminalFixture(t, true)
	c := f.c
	calls := 0
	unknown := errors.New("private post-link current read unavailable; not TCP or Root death")
	fail := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		calls++
		if calls == 3 {
			return intrusionStartupCurrentTargetHealth{}, unknown
		}
		return f.read(ctx, l, g, b, a, n)
	}
	if _, err := c.s.publishIntrusionStartupCurrentTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), f.retired, fail); !errors.Is(err, unknown) {
		t.Fatal(calls, err)
	}
	stored, pin, err := c.s.readIntrusionStartupTargetTerminal(c.g.ID)
	if err != nil || !pin.Exists {
		t.Fatal("publication lost after unknown outcome", err)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	next, err := c.s.publishIntrusionStartupCurrentTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), f.retired, f.read)
	if err != nil || next.pin != pin || !bytes.Equal(stored.raw, next.candidate.raw) || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("explicit resume replaced durable original", err)
	}
	guard, err := c.s.intrusionBackendGuardRawPending()
	if err != nil || !bytes.Equal(guard, c.guard) {
		t.Fatal("post-link unknown removed guard", err)
	}
}

func TestIntrusionCurrentTerminalUnknownBeforeLinkKeepsGuard(t *testing.T) {
	for _, stop := range []int{1, 2} {
		name := "before-directory"
		if stop == 2 {
			name = "before-link"
		}
		t.Run(name, func(t *testing.T) {
			f := intrusionCurrentTerminalFixture(t, true)
			c := f.c
			calls := 0
			unknown := errors.New("private pre-link observation unavailable")
			fail := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupCurrentTargetHealth, error) {
				calls++
				if calls == stop {
					return intrusionStartupCurrentTargetHealth{}, unknown
				}
				return f.read(ctx, l, g, b, a, n)
			}
			if _, err := c.s.publishIntrusionStartupCurrentTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), f.retired, fail); !errors.Is(err, unknown) {
				t.Fatal(err)
			}
			if _, _, err := c.s.readIntrusionStartupTargetTerminal(c.g.ID); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unknown pre-link outcome produced terminal", err)
			}
			guard, err := c.s.intrusionBackendGuardRawPending()
			if err != nil || !bytes.Equal(guard, c.guard) {
				t.Fatal("pre-link unknown closed guard", err)
			}
		})
	}
}

func TestIntrusionCurrentTerminalRejectsChangedPublishedOriginal(t *testing.T) {
	f := intrusionCurrentTerminalFixture(t, true)
	c := f.c
	if _, err := c.s.publishIntrusionStartupCurrentTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), f.retired, f.read); err != nil {
		t.Fatal(err)
	}
	root, err := c.s.intrusionJournalRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	dir, _, err := intrusionBackendOpenPrivate(root, intrusionStartupTerminals, false)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err = dir.WriteFile(c.g.ID+".json", []byte("{partial"), 0600); err != nil {
		t.Fatal(err)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	calls := 0
	deny := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		calls++
		return intrusionStartupCurrentTargetHealth{}, errors.New("must refuse before read")
	}
	if _, err = c.s.publishIntrusionStartupCurrentTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), f.retired, deny); err == nil || calls != 0 {
		t.Fatal("changed terminal adopted", calls, err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("partial original repaired")
	}
}

func TestIntrusionCurrentTerminalFixedReaderRefusesConstructedHost(t *testing.T) {
	f := intrusionCurrentTerminalFixture(t, true)
	c := f.c
	calls := 0
	c.s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
		calls++
		t.Fatal("fixture reached actual native query")
		return "", nil
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	if _, err := c.s.publishIntrusionStartupCurrentTargetTerminal(context.Background(), c.lock, c.g, c.guard, core.ID(), f.retired); err == nil || calls != 0 {
		t.Fatal("constructed namespace accepted", err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("fixed refusal wrote terminal")
	}
}

func TestIntrusionCurrentWitnessEraAndExactSecond(t *testing.T) {
	c, a, s, tickets, generation := intrusionCurrentTargetFixture(t, true)
	h, err := qualifyIntrusionStartupCurrentTargetPair(c.g, c.guard, a, s, s, tickets, generation)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw, err := intrusionStartupCurrentRetirementWitness(&h, now.UnixNano())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = qualifyIntrusionStartupCurrentWitness(c.g, a, h.Runtime.Manager, raw, now.UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if _, _, err = qualifyIntrusionStartupCurrentWitness(c.g, a, h.Runtime.Manager, raw, "9999-01-01T00:00:00Z"); err == nil {
		t.Fatal("UnixNano year wrap accepted")
	}
}
