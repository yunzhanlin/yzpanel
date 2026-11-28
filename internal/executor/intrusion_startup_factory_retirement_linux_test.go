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

	"local/panel/internal/core"
)

func TestIntrusionFactoryRetirementCompleteOriginalsAndReadOnlyResume(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	if e := c.s.retireIntrusionStartupTargetFactoryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e != nil {
		t.Fatal("retire", e)
	}
	if _, e := os.Lstat(filepath.Join(c.s.Config.StateDir, intrusionFactoryTransitionDirectory)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("active tree still present", e)
	}
	got, e := c.s.readIntrusionStartupTargetFactoryOriginals(context.Background(), c.g, c.guard, f.retired.archive.image.Ledger, f.retired.archive.image.Target)
	if e != nil || !reflect.DeepEqual(got, f.retired.archive.image.Factory) {
		t.Fatal("retired full original reader", e)
	}
	if e = c.s.intrusionPendingAdmission(); e == nil {
		t.Fatal("retirement alone opened pending")
	}
	before := intrusionUpgradeInventory(t, c.s.Config.StateDir)
	noRead := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		t.Fatal("recorded retirement replayed current read")
		return intrusionStartupCurrentTargetHealth{}, nil
	}
	noFinal := func(context.Context, intrusionStartupCurrentTargetHealth, func() error) error {
		t.Fatal("recorded retirement replayed final action")
		return nil
	}
	if e = c.s.retireIntrusionStartupTargetFactoryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, noRead, noFinal); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.StateDir)) {
		t.Fatal("resume changed original records")
	}
}

func TestIntrusionFactoryRetirementMoveUnknownResumesOriginal(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	unknown := errors.New("private callback outcome unknown after actual rename")
	final := func(_ context.Context, _ intrusionStartupCurrentTargetHealth, finish func() error) error {
		if e := finish(); e != nil {
			return e
		}
		return unknown
	}
	if e := c.s.retireIntrusionStartupTargetFactoryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, final); !errors.Is(e, unknown) {
		t.Fatal(e)
	}
	r, e := c.s.intrusionFactoryRetirementRoot(c.g, false)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	original, e := readIntrusionFactoryRetirementRecords(r, x.published, f.retired.archive)
	if e != nil || !original.IntentPin.Exists || original.ReceiptPin.Exists {
		t.Fatal("missing move intent or fabricated receipt", e)
	}
	if _, _, e = c.s.openIntrusionRetiredFactory(c.g); e == nil {
		t.Fatal("unacknowledged move treated as readable complete state")
	}
	noRead := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		t.Fatal("unknown rename replayed current native")
		return intrusionStartupCurrentTargetHealth{}, nil
	}
	noFinal := func(context.Context, intrusionStartupCurrentTargetHealth, func() error) error {
		t.Fatal("unknown rename replayed move")
		return nil
	}
	if e = c.s.retireIntrusionStartupTargetFactoryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, noRead, noFinal); e != nil {
		t.Fatal(e)
	}
	after, e := readIntrusionFactoryRetirementRecords(r, x.published, f.retired.archive)
	if e != nil || after.IntentPin != original.IntentPin || !bytes.Equal(after.IntentRaw, original.IntentRaw) || !after.ReceiptPin.Exists {
		t.Fatal("original intent changed", e)
	}
	if e = c.s.intrusionPendingAdmission(); e == nil {
		t.Fatal("metadata completion bypassed security pending")
	}
}

func TestIntrusionFactoryRetirementRejectsChangedOriginalBeforeMove(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	name := filepath.Join(c.s.Config.StateDir, intrusionFactoryTransitionDirectory, intrusionBackendOperationName(c.g), intrusionStartupTargetFactoryOriginalNames[0])
	old, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(name, append(old, ' '), 0600); e != nil {
		t.Fatal(e)
	}
	source := filepath.Join(c.s.Config.StateDir, intrusionFactoryTransitionDirectory)
	before := intrusionUpgradeInventory(t, source)
	if e = c.s.retireIntrusionStartupTargetFactoryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e == nil {
		t.Fatal("changed original moved")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, source)) {
		t.Fatal("changed original repaired or removed")
	}
	if e = c.s.intrusionFactoryTransitionPending(); e == nil {
		t.Fatal("active corrupt source ignored")
	}
}

func TestIntrusionFactoryRetirementMissingIntentNeverAdoptsMovedTree(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	r, e := c.s.intrusionFactoryRetirementRoot(c.g, true)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	// Private fixture only: absence without the product's durable intent.
	if e = os.Rename(filepath.Join(c.s.Config.StateDir, intrusionFactoryTransitionDirectory), filepath.Join(r.Name(), intrusionFactoryRetiredBase)); e != nil {
		t.Fatal(e)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.StateDir)
	if e = c.s.retireIntrusionStartupTargetFactoryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e == nil {
		t.Fatal("missing intent reconstructed from current location")
	}
	if e = c.s.intrusionFactoryTransitionPending(); e == nil {
		t.Fatal("missing intent opened global factory gate")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.StateDir)) {
		t.Fatal("missing intent repaired")
	}
}

func TestIntrusionFactoryRetirementRejectsResealedIntentAndUnknownTree(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	if e := c.s.retireIntrusionStartupTargetFactoryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e != nil {
		t.Fatal(e)
	}
	r, e := c.s.intrusionFactoryRetirementRoot(c.g, false)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	original, e := readIntrusionFactoryRetirementRecords(r, x.published, f.retired.archive)
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"other-id", "other-attempt", "unknown-format", "terminal-inode", "archive-inode", "base-inode", "base-mode", "manager", "generation", "one-nonce", "future-era"} {
		t.Run(kind, func(t *testing.T) {
			var i intrusionFactoryRetirementIntent
			if json.Unmarshal(original.IntentRaw, &i) != nil {
				t.Fatal("fixture decode")
			}
			switch kind {
			case "other-id":
				i.ID = core.ID()
			case "other-attempt":
				i.Attempt = core.ID()
			case "unknown-format":
				i.Format = 2
			case "terminal-inode":
				i.Terminal.Inode++
			case "archive-inode":
				i.Archive.Inode++
			case "base-inode":
				i.Base.Inode = 0
			case "base-mode":
				i.Base.Mode = 0755
			case "manager":
				i.Observed.Manager = c.g.Startup.Manager
			case "generation":
				i.Observed.Generation = c.g.Protection.BeforeGeneration
			case "future-era":
				i.Observed.At = "9999-01-01T00:00:00Z"
			case "one-nonce":
				var w intrusionStartupCurrentRetirementTickets
				json.Unmarshal([]byte(i.Observed.CurrentTickets), &w)
				w.Samples[1].Nonce = w.Samples[0].Nonce
				raw, _ := json.Marshal(w)
				i.Observed.CurrentTickets = string(append(raw, '\n'))
			default:
				t.Fatal(kind)
			}
			if e := qualifyIntrusionFactoryRetirementIntent(i, x.published, f.retired.archive); e == nil {
				t.Fatal("resealed intent accepted", kind)
			}
		})
	}
	if e = r.WriteFile("unexpected.json", []byte("{}\n"), 0600); e != nil {
		t.Fatal(e)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.StateDir)
	if _, _, e = c.s.openIntrusionRetiredFactory(c.g); e == nil {
		t.Fatal("unknown tree accepted")
	}
	if e = c.s.intrusionFactoryTransitionPending(); e == nil {
		t.Fatal("unknown tree opened gate")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.StateDir)) {
		t.Fatal("unknown tree repaired")
	}
}

func TestIntrusionFactoryRetirementFullPendingAndGlobalClosure(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	if e := c.s.completeIntrusionStartupCurrentTargetRecoveryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e != nil {
		t.Fatal("complete", e)
	}
	if e := c.s.intrusionPendingAdmission(); e != nil {
		t.Fatal("complete global admission", e)
	}
	beforeS := intrusionUpgradeInventory(t, c.s.Config.StateDir)
	beforeG := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	noRead := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		t.Fatal("full closed query replayed native")
		return intrusionStartupCurrentTargetHealth{}, nil
	}
	noFinal := func(context.Context, intrusionStartupCurrentTargetHealth, func() error) error {
		t.Fatal("full closed query replayed action")
		return nil
	}
	if e := c.s.completeIntrusionStartupCurrentTargetRecoveryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, noRead, noFinal); e != nil {
		t.Fatal("complete readonly query", e)
	}
	if !reflect.DeepEqual(beforeS, intrusionUpgradeInventory(t, c.s.Config.StateDir)) || !reflect.DeepEqual(beforeG, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("full completed history changed")
	}
}

func TestIntrusionFactoryRetirementPartialReceiptAndForeignActiveBlock(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	if e := c.s.retireIntrusionStartupTargetFactoryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e != nil {
		t.Fatal(e)
	}
	r, e := c.s.intrusionFactoryRetirementRoot(c.g, false)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	saved, e := r.ReadFile(intrusionFactoryRetirementReceiptLeaf)
	if e != nil {
		t.Fatal(e)
	}
	if e = r.WriteFile(intrusionFactoryRetirementReceiptLeaf, []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e = c.s.openIntrusionRetiredFactory(c.g); e == nil {
		t.Fatal("partial receipt accepted")
	}
	// Restore only this test's deliberate corruption, not a product repair.
	if e = r.WriteFile(intrusionFactoryRetirementReceiptLeaf, saved, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(c.s.Config.StateDir, intrusionFactoryTransitionDirectory), 0700); e != nil {
		t.Fatal(e)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.StateDir)
	if _, _, e = c.s.openIntrusionRetiredFactory(c.g); e == nil {
		t.Fatal("foreign active root ignored")
	}
	if e = c.s.retireIntrusionStartupTargetFactoryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e == nil {
		t.Fatal("conflicting locations accepted")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.StateDir)) {
		t.Fatal("foreign root changed")
	}
}

func TestIntrusionFactoryRetirementFixedNativeRefusesConstructedHost(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	before := intrusionUpgradeInventory(t, filepath.Join(c.s.Config.StateDir, intrusionFactoryTransitionDirectory))
	final := func(ctx context.Context, h intrusionStartupCurrentTargetHealth, finish func() error) error {
		return c.s.withIntrusionStartupCurrentFinalNative(ctx, c.g, h, finish)
	}
	if e := c.s.retireIntrusionStartupTargetFactoryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, final); e == nil {
		t.Fatal("real final native accepted private constructed host")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, filepath.Join(c.s.Config.StateDir, intrusionFactoryTransitionDirectory))) {
		t.Fatal("native refusal moved source")
	}
	r, e := c.s.intrusionFactoryRetirementRoot(c.g, false)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	records, e := readIntrusionFactoryRetirementRecords(r, x.published, f.retired.archive)
	if e != nil || records.IntentPin.Exists || records.ReceiptPin.Exists {
		t.Fatal("native refusal wrote intent", e)
	}
}

func TestIntrusionFactoryRetirementForeignPendingBlocksUnknownMoveFinish(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	unknown := errors.New("private post-move unknown")
	final := func(_ context.Context, _ intrusionStartupCurrentTargetHealth, finish func() error) error {
		if e := finish(); e != nil {
			return e
		}
		return unknown
	}
	if e := c.s.retireIntrusionStartupTargetFactoryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, final); !errors.Is(e, unknown) {
		t.Fatal(e)
	}
	root, e := c.s.intrusionJournalRoot()
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	// Deliberate private fixture replacement; no product repair follows it.
	if e = root.Remove(intrusionPendingName); e != nil {
		t.Fatal(e)
	}
	if e = root.WriteFile(intrusionPendingName, c.guard, 0600); e != nil {
		t.Fatal(e)
	}
	beforeS := intrusionUpgradeInventory(t, c.s.Config.StateDir)
	beforeG := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	if e = c.s.retireIntrusionStartupTargetFactoryWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e == nil {
		t.Fatal("byte-identical foreign pending authorized metadata finish")
	}
	if !reflect.DeepEqual(beforeS, intrusionUpgradeInventory(t, c.s.Config.StateDir)) || !reflect.DeepEqual(beforeG, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("foreign pending or prior intent changed")
	}
}
