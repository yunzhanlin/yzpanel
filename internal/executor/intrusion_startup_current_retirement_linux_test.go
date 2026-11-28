//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"local/panel/internal/core"
)

type intrusionCurrentRetirementReader func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error)

// Real private files; process, ticket and native observations constructed.
// Each boundary gets two new challenges/times, never reuses prior health.
func intrusionCurrentRetirementFixture(t *testing.T, original bool) (*intrusionStartupFileControl, intrusionStartupProtocolTargetArchive, intrusionCurrentRetirementReader) {
	t.Helper()
	c, a, s, tickets, generation := intrusionCurrentTargetFixture(t, original)
	read := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > 30*time.Second {
			return intrusionStartupCurrentTargetHealth{}, errors.New("unbounded current retirement")
		}
		if err := intrusionStartupLaterTargetNativeCurrent(n, a); err != nil {
			return intrusionStartupCurrentTargetHealth{}, err
		}
		if err := c.s.intrusionStartupLaterTargetPermanentCurrent(g, a); err != nil {
			return intrusionStartupCurrentTargetHealth{}, err
		}
		factory, err := c.s.readIntrusionStartupTargetFactoryOriginals(ctx, g, b, a.image.Ledger, a.image.Target)
		if err != nil || !reflect.DeepEqual(factory, s.Factory) {
			return intrusionStartupCurrentTargetHealth{}, errors.Join(errors.New("private original factory changed"), err)
		}
		v := tickets
		for i := range v {
			v[i].metadata.Nonce = core.ID()
			v[i].metadata.WallNS = time.Now().UnixNano()
			clock, e := intrusionCurrentClock()
			if e != nil {
				return intrusionStartupCurrentTargetHealth{}, e
			}
			v[i].metadata.Boottime = clock
		}
		return qualifyIntrusionStartupCurrentTargetPair(g, b, a, s, s, v, generation)
	}
	return c, a, read
}

func TestIntrusionCurrentRetirementCompleteAndReadOnlyResume(t *testing.T) {
	for _, original := range []bool{true, false} {
		name := "successor"
		if original {
			name = "original"
		}
		t.Run(name, func(t *testing.T) {
			c, a, read := intrusionCurrentRetirementFixture(t, original)
			calls := 0
			sample := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupCurrentTargetHealth, error) {
				calls++
				return read(ctx, l, g, b, a, n)
			}
			first, err := c.s.retireIntrusionStartupCurrentTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, sample)
			if err != nil || !first.intent.Exists || calls < 6 {
				t.Fatal(calls, err)
			}
			moved, root, retired := intrusionTargetRetirementPosition(t, c)
			defer root.Close()
			defer retired.Close()
			i, body, pin, exists, err := readIntrusionStartupTargetRetirementIntent(retired, c.g, c.guard, a)
			if err != nil || !exists || moved != 3 || i.Format != 3 || i.Kind != intrusionStartupCurrentRetirementKind || i.CurrentTickets == "" {
				t.Fatal(moved, i.Format, err)
			}
			if err = qualifyIntrusionStartupRetirementIntentEvidence(c.g, a, i); err != nil {
				t.Fatal(err)
			}
			if _, _, err = readIntrusionStartupRetirementIntent(retired, c.g, c.guard); err == nil {
				t.Fatal("legacy reader adopted current record")
			}
			before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
			prior := calls
			again, err := c.s.retireIntrusionStartupCurrentTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, sample)
			if err != nil || again.intent != first.intent || again.directories != first.directories || calls <= prior {
				t.Fatal("resume reused prior health or replaced inodes", err)
			}
			_, body2, pin2, _, err := readIntrusionStartupTargetRetirementIntent(retired, c.g, c.guard, a)
			if err != nil || !bytes.Equal(body, body2) || pin != pin2 || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
				t.Fatal("historical first witness was rewritten", err)
			}
			guard, err := c.s.intrusionBackendGuardRawPending()
			if err != nil || !bytes.Equal(guard, c.guard) {
				t.Fatal("current retirement closed guard", err)
			}
		})
	}
}

func intrusionCurrentRetirementResumePrefix(t *testing.T, stop int) {
	t.Helper()
	c, a, read := intrusionCurrentRetirementFixture(t, true)
	interrupted := errors.New("private component stopped after exact moved prefix")
	fail := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		root, err := c.s.intrusionJournalRoot()
		if err != nil {
			return intrusionStartupCurrentTargetHealth{}, err
		}
		defer root.Close()
		retired, err := intrusionStartupRetirementRoot(root, g, false)
		if err == nil {
			_, moved, e := intrusionStartupRetirementLocations(root, retired)
			retired.Close()
			if e != nil {
				return intrusionStartupCurrentTargetHealth{}, e
			}
			if moved == stop {
				return intrusionStartupCurrentTargetHealth{}, interrupted
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return intrusionStartupCurrentTargetHealth{}, err
		}
		return read(ctx, l, g, b, a, n)
	}
	if _, err := c.s.retireIntrusionStartupCurrentTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, fail); !errors.Is(err, interrupted) {
		t.Fatal(err)
	}
	moved, root, retired := intrusionTargetRetirementPosition(t, c)
	i, raw, pin, exists, err := readIntrusionStartupTargetRetirementIntent(retired, c.g, c.guard, a)
	retired.Close()
	root.Close()
	if err != nil || !exists || moved != stop || i.CurrentTickets == "" {
		t.Fatal(moved, err)
	}
	next, err := c.s.retireIntrusionStartupCurrentTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, read)
	if err != nil || next.intent != pin {
		t.Fatal("original prefix not resumed", err)
	}
	moved, root, retired = intrusionTargetRetirementPosition(t, c)
	defer root.Close()
	defer retired.Close()
	_, after, now, _, err := readIntrusionStartupTargetRetirementIntent(retired, c.g, c.guard, a)
	if err != nil || moved != 3 || now != pin || !bytes.Equal(raw, after) {
		t.Fatal("resume rebuilt intent/time/witness", err)
	}
}
func TestIntrusionCurrentRetirementResumePrefixOne(t *testing.T) {
	intrusionCurrentRetirementResumePrefix(t, 1)
}
func TestIntrusionCurrentRetirementResumePrefixTwo(t *testing.T) {
	intrusionCurrentRetirementResumePrefix(t, 2)
}
func TestIntrusionCurrentRetirementResumePrefixThree(t *testing.T) {
	intrusionCurrentRetirementResumePrefix(t, 3)
}

func TestIntrusionCurrentRetirementRejectsOmittedOrMixedProof(t *testing.T) {
	c, a, read := intrusionCurrentRetirementFixture(t, true)
	baseline := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	for _, kind := range []string{"unknown", "missing-metadata", "hash", "count", "identity", "runtime", "scope", "expiry-count", "future-clock"} {
		t.Run(kind, func(t *testing.T) {
			callback := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupCurrentTargetHealth, error) {
				if kind == "unknown" {
					return intrusionStartupCurrentTargetHealth{}, errors.New("private unknown response")
				}
				h, err := read(ctx, l, g, b, a, n)
				if err != nil {
					return h, err
				}
				switch kind {
				case "missing-metadata":
					h.tickets = [2]intrusionCurrentTicketObservation{}
				case "hash":
					h.TicketSHA256[0] = core.Hash("different")
				case "count":
					h.OriginalMatched++
				case "identity":
					h.OriginalRecipient = false
				case "runtime":
					h.Runtime.ActiveAddresses = []string{}
				case "scope":
					h.Runtime.Manager = g.Startup.Manager
				case "expiry-count":
					h.OriginalExpired++
				case "future-clock":
					clock, e := intrusionCurrentClock()
					if e != nil {
						return h, e
					}
					for i := range h.tickets {
						h.tickets[i].metadata.Boottime = clock + int64(time.Second) + int64(i)
					}
					proof, e := qualifyIntrusionStartupCurrentTicketPair(g, a, h.Runtime.Manager, h.tickets)
					if e != nil {
						return h, e
					}
					h.TicketSHA256 = proof.SHA256
				default:
					t.Fatal("negative fixture has no mutation", kind)
				}
				return h, nil
			}
			if _, err := c.s.retireIntrusionStartupCurrentTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, callback); err == nil {
				t.Fatal("bad health allowed retirement", kind)
			}
			if !reflect.DeepEqual(baseline, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
				t.Fatal("unknown first health created intent or moved records")
			}
		})
	}
	calls := 0
	old := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupLaterTargetHealth, error) {
		calls++
		return intrusionStartupLaterTargetHealth{}, nil
	}
	if _, err := c.s.retireIntrusionStartupTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, old); err == nil || calls != 0 {
		t.Fatal("new profile bypassed query via old reader")
	}
	if !reflect.DeepEqual(baseline, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("bypass refusal changed state")
	}
}

func TestIntrusionCurrentRetirementIntentVersionsAndTime(t *testing.T) {
	c, a, s, tickets, generation := intrusionCurrentTargetFixture(t, true)
	h, err := qualifyIntrusionStartupCurrentTargetPair(c.g, c.guard, a, s, s, tickets, generation)
	if err != nil {
		t.Fatal(err)
	}
	recorded := time.Now()
	witness, err := intrusionStartupCurrentRetirementWitness(&h, recorded.UnixNano())
	if err != nil {
		t.Fatal(err)
	}
	i := intrusionStartupTargetRetirementIntent{Format: 3, Kind: intrusionStartupCurrentRetirementKind, ID: c.g.ID, Attempt: c.g.Attempt, GuardSHA256: hardeningJournalDigest(c.guard), Archive: a.pin, FirstManager: h.Runtime.Manager, FirstGeneration: h.Runtime.Generation, At: recorded.UTC().Format(time.RFC3339), CurrentTickets: witness}
	if err = qualifyIntrusionStartupRetirementIntentEvidence(c.g, a, i); err != nil {
		t.Fatal("subsecond witness refused by seconds-only intent", err)
	}
	for _, kind := range []string{"format2", "kind", "missing", "partial", "challenge", "pid", "same-challenge", "future-recorded", "after-record", "before-record-window", "old-profile", "unknown-profile"} {
		t.Run(kind, func(t *testing.T) {
			bad := i
			g := c.g
			var v intrusionStartupCurrentRetirementTickets
			json.Unmarshal([]byte(witness), &v)
			switch kind {
			case "format2":
				bad.Format = 2
			case "kind":
				bad.Kind = intrusionStartupTargetRetirementKind
			case "missing":
				bad.CurrentTickets = ""
			case "partial":
				bad.CurrentTickets = "{partial"
			case "challenge":
				v.Samples[0].Nonce = ""
			case "pid":
				v.Samples[0].PID++
			case "same-challenge":
				v.Samples[1].Nonce = v.Samples[0].Nonce
			case "future-recorded":
				v.RecordedWallNS += int64(time.Second)
			case "after-record":
				v.Samples[1].WallNS = v.RecordedWallNS + 1
			case "before-record-window":
				v.Samples[0].WallNS = v.RecordedWallNS - int64(31*time.Second)
			case "old-profile":
				plan := *g.Startup
				plan.TicketMetadata = 0
				g.Startup = &plan
			case "unknown-profile":
				plan := *g.Startup
				plan.TicketMetadata = 2
				g.Startup = &plan
			}
			if bad.CurrentTickets == witness {
				raw, _ := json.Marshal(v)
				bad.CurrentTickets = string(append(raw, '\n'))
			}
			if err := qualifyIntrusionStartupRetirementIntentEvidence(g, a, bad); err == nil {
				t.Fatal("mismatched historical witness accepted", kind)
			}
		})
	}
	// Existing zero field keeps the old wire free of new capability data.
	old := i
	old.Format, old.Kind, old.CurrentTickets = 2, intrusionStartupTargetRetirementKind, ""
	raw, _ := json.Marshal(old)
	if bytes.Contains(raw, []byte("current_tickets")) {
		t.Fatal("old wire changed")
	}
}

func TestIntrusionCurrentRetirementChangedMovedSource(t *testing.T) {
	c, a, read := intrusionCurrentRetirementFixture(t, true)
	stopped := errors.New("private stop before second move")
	callback := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		if _, err := os.Stat(filepath.Join(c.s.Config.SecurityDir, intrusionStartupRetiredDirectory, intrusionBackendOperationName(g), intrusionStartupFileDirectory)); err == nil {
			return intrusionStartupCurrentTargetHealth{}, stopped
		}
		return read(ctx, l, g, b, a, n)
	}
	if _, err := c.s.retireIntrusionStartupCurrentTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, callback); !errors.Is(err, stopped) {
		t.Fatal(err)
	}
	f := filepath.Join(c.s.Config.SecurityDir, intrusionStartupRetiredDirectory, intrusionBackendOperationName(c.g), intrusionStartupFileDirectory, intrusionBackendOperationName(c.g), "spec.json")
	if err := os.WriteFile(f, []byte("{partial"), 0600); err != nil {
		t.Fatal(err)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	calls := 0
	denied := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		calls++
		return intrusionStartupCurrentTargetHealth{}, errors.New("must refuse before query")
	}
	if _, err := c.s.retireIntrusionStartupCurrentTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, denied); err == nil || calls != 0 {
		t.Fatal("changed original prefix admitted", calls, err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("changed original was repaired")
	}
	if _, err := intrusionStartupCurrentRetirementWitness(nil, 0); err == nil {
		t.Fatal("nil witness adopted")
	}
}
