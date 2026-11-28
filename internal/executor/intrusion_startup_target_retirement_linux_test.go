//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func intrusionTargetRetirementFixture(t *testing.T) (*intrusionStartupFileControl, intrusionStartupProtocolTargetArchive, func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupLaterTargetHealth, error)) {
	t.Helper()
	c, a, sample, generation, _ := intrusionLaterTargetFixture(t)
	health, err := qualifyIntrusionStartupLaterTargetPair(c.g, c.guard, a, sample, sample, generation)
	if err != nil {
		t.Fatal(err)
	}
	read := func(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, archive intrusionStartupProtocolTargetArchive, native *os.Root) (intrusionStartupLaterTargetHealth, error) {
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > 30*time.Second {
			return intrusionStartupLaterTargetHealth{}, errors.New("unbounded retirement")
		}
		if err := intrusionStartupLaterTargetNativeCurrent(native, archive); err != nil {
			return intrusionStartupLaterTargetHealth{}, err
		}
		if err := c.s.intrusionStartupLaterTargetPermanentCurrent(g, archive); err != nil {
			return intrusionStartupLaterTargetHealth{}, err
		}
		factory, err := c.s.readIntrusionStartupTargetFactoryOriginals(ctx, g, guard, archive.image.Ledger, archive.image.Target)
		if err != nil || !reflect.DeepEqual(factory, health.Factory) {
			return intrusionStartupLaterTargetHealth{}, errors.Join(errors.New("private factory changed"), err)
		}
		return health, nil // Constructed runtime/native health, not an actual daemon.
	}
	return c, a, read
}

func intrusionTargetRetirementPosition(t *testing.T, c *intrusionStartupFileControl) (int, *os.Root, *os.Root) {
	t.Helper()
	root, err := c.s.intrusionJournalRoot()
	if err != nil {
		t.Fatal(err)
	}
	retired, err := intrusionStartupRetirementRoot(root, c.g, false)
	if err != nil {
		root.Close()
		t.Fatal(err)
	}
	_, moved, err := intrusionStartupRetirementLocations(root, retired)
	if err != nil {
		root.Close()
		retired.Close()
		t.Fatal(err)
	}
	return moved, root, retired
}

func TestIntrusionTargetRetirementCompleteAndReadOnlyResume(t *testing.T) {
	c, a, read := intrusionTargetRetirementFixture(t)
	calls := 0
	observe := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupLaterTargetHealth, error) {
		calls++
		return read(ctx, l, g, b, a, n)
	}
	first, err := c.s.retireIntrusionStartupTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, observe)
	if err != nil || !first.intent.Exists || calls < 6 {
		t.Fatal("retirement/current boundary", calls, err)
	}
	for _, pin := range first.directories {
		if !pin.Exists || pin.Mode != uint32(os.ModeDir|0700) {
			t.Fatal("missing retired original", pin)
		}
	}
	moved, root, retired := intrusionTargetRetirementPosition(t, c)
	defer root.Close()
	defer retired.Close()
	if moved != 3 {
		t.Fatal(moved)
	}
	if _, _, err = readIntrusionStartupRetirementIntent(retired, c.g, c.guard); err == nil {
		t.Fatal("legacy format1 reader adopted target intent")
	}
	intent, body, pin, exists, err := readIntrusionStartupTargetRetirementIntent(retired, c.g, c.guard, a)
	if err != nil || !exists || pin != first.intent || intent.Format != 2 {
		t.Fatal(err)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	previous := calls
	again, err := c.s.retireIntrusionStartupTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, observe)
	if err != nil || again.intent != first.intent || again.directories != first.directories || calls <= previous {
		t.Fatal("explicit resume reused old health or replaced evidence", err)
	}
	_, raw, now, _, err := readIntrusionStartupTargetRetirementIntent(retired, c.g, c.guard, a)
	if err != nil || !bytes.Equal(raw, body) || now != pin || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("completed observation rewrote records", err)
	}
	guard, err := c.s.intrusionBackendGuardRawPending()
	if err != nil || !bytes.Equal(guard, c.guard) {
		t.Fatal("retirement closed guard", err)
	}
}

func TestIntrusionTargetRetirementUnknownBeforeIntentKeepsAllSources(t *testing.T) {
	c, a, read := intrusionTargetRetirementFixture(t)
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	unknown := errors.New("constructed unknown current later health")
	denied := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupLaterTargetHealth, error) {
		return intrusionStartupLaterTargetHealth{}, unknown
	}
	if _, err := c.s.retireIntrusionStartupTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, denied); !errors.Is(err, unknown) {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("initial unknown created intent or moved records")
	}
	wrong := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupLaterTargetHealth, error) {
		h, e := read(ctx, l, g, b, a, n)
		h.Manager = g.Startup.Manager
		return h, e
	}
	if _, err := c.s.retireIntrusionStartupTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, wrong); err == nil {
		t.Fatal("old process granted retirement")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("invalid health changed sources")
	}
}

func TestIntrusionTargetRetirementResumesOnlyOriginalMovedPrefix(t *testing.T) {
	for _, stop := range []int{1, 2, 3} {
		t.Run(string(rune('0'+stop)), func(t *testing.T) {
			c, a, read := intrusionTargetRetirementFixture(t)
			unknown := errors.New("private observation interrupted after move")
			fail := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupLaterTargetHealth, error) {
				root, err := c.s.intrusionJournalRoot()
				if err != nil {
					return intrusionStartupLaterTargetHealth{}, err
				}
				defer root.Close()
				retired, e := intrusionStartupRetirementRoot(root, g, false)
				if e == nil {
					_, moved, err := intrusionStartupRetirementLocations(root, retired)
					retired.Close()
					if err != nil {
						return intrusionStartupLaterTargetHealth{}, err
					}
					if moved == stop {
						return intrusionStartupLaterTargetHealth{}, unknown
					}
				} else if !errors.Is(e, os.ErrNotExist) {
					return intrusionStartupLaterTargetHealth{}, e
				}
				return read(ctx, l, g, b, a, n)
			}
			if _, err := c.s.retireIntrusionStartupTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, fail); !errors.Is(err, unknown) {
				t.Fatal(err)
			}
			moved, root, retired := intrusionTargetRetirementPosition(t, c)
			if moved != stop {
				t.Fatal("wrong original prefix", moved, stop)
			}
			_, body, pin, exists, err := readIntrusionStartupTargetRetirementIntent(retired, c.g, c.guard, a)
			retired.Close()
			root.Close()
			if err != nil || !exists {
				t.Fatal(err)
			}
			done, err := c.s.retireIntrusionStartupTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, read)
			if err != nil || done.intent != pin {
				t.Fatal("explicit original continuation refused", err)
			}
			moved, root, retired = intrusionTargetRetirementPosition(t, c)
			defer root.Close()
			defer retired.Close()
			if moved != 3 {
				t.Fatal(moved)
			}
			_, after, now, _, err := readIntrusionStartupTargetRetirementIntent(retired, c.g, c.guard, a)
			if err != nil || !bytes.Equal(body, after) || now != pin {
				t.Fatal("continuation repaired intent or reset its time", err)
			}
		})
	}
}

func TestIntrusionTargetRetirementRejectsForeignOrPartialIntent(t *testing.T) {
	for _, kind := range []string{"partial", "legacy-format", "unknown-entry"} {
		t.Run(kind, func(t *testing.T) {
			c, a, _ := intrusionTargetRetirementFixture(t)
			root, err := c.s.intrusionJournalRoot()
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			retired, err := intrusionStartupRetirementRoot(root, c.g, true)
			if err != nil {
				t.Fatal(err)
			}
			defer retired.Close()
			leaf := intrusionStartupRetirementIntentLeaf
			body := []byte("{partial")
			if kind == "legacy-format" {
				v := intrusionStartupRetirementIntent{1, c.g.ID, c.g.Attempt, hardeningJournalDigest(c.guard), a.pin}
				body, _ = intrusionStartupTargetCanonical(v)
			}
			if kind == "unknown-entry" {
				leaf = "unknown.partial"
			}
			if err = retired.WriteFile(leaf, body, 0600); err != nil {
				t.Fatal(err)
			}
			before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
			calls := 0
			read := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupLaterTargetHealth, error) {
				calls++
				return intrusionStartupLaterTargetHealth{}, errors.New("must not read health")
			}
			if _, err = c.s.retireIntrusionStartupTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, read); err == nil || calls != 0 {
				t.Fatal("unknown intent adopted", calls, err)
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
				t.Fatal("unknown original was repaired or moved")
			}
		})
	}
}

func TestIntrusionTargetRetirementRejectsChangedMovedSource(t *testing.T) {
	c, a, read := intrusionTargetRetirementFixture(t)
	interrupted := errors.New("private stop at first moved tree")
	fail := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupLaterTargetHealth, error) {
		if _, err := os.Stat(filepath.Join(c.s.Config.SecurityDir, intrusionStartupRetiredDirectory, intrusionBackendOperationName(g), intrusionStartupFileDirectory)); err == nil {
			return intrusionStartupLaterTargetHealth{}, interrupted
		}
		return read(ctx, l, g, b, a, n)
	}
	if _, err := c.s.retireIntrusionStartupTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, fail); !errors.Is(err, interrupted) {
		t.Fatal(err)
	}
	path := filepath.Join(c.s.Config.SecurityDir, intrusionStartupRetiredDirectory, intrusionBackendOperationName(c.g), intrusionStartupFileDirectory, intrusionBackendOperationName(c.g), "spec.json")
	if err := os.WriteFile(path, []byte("{partial"), 0600); err != nil {
		t.Fatal(err)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	calls := 0
	denied := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupLaterTargetHealth, error) {
		calls++
		return intrusionStartupLaterTargetHealth{}, errors.New("must not sample")
	}
	if _, err := c.s.retireIntrusionStartupTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, denied); err == nil || calls != 0 {
		t.Fatal("changed retired source admitted", calls, err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("changed moved source repaired or advanced")
	}
}
