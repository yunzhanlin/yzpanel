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
	"strings"
	"testing"

	"local/panel/internal/core"
)

type intrusionCurrentCloseFixtureState struct {
	f         intrusionCurrentTerminalFixtureState
	published intrusionStartupPublishedCurrentTargetTerminal
}

func intrusionCurrentCloseFixture(t *testing.T) intrusionCurrentCloseFixtureState {
	t.Helper()
	f := intrusionCurrentTerminalFixture(t, true)
	p, e := f.c.s.publishIntrusionStartupCurrentTargetTerminalWithHealth(context.Background(), f.c.lock, f.c.g, f.c.guard, core.ID(), f.retired, f.read)
	if e != nil {
		t.Fatal(e)
	}
	return intrusionCurrentCloseFixtureState{f, p}
}
func intrusionCurrentCloseComponentFinal(_ context.Context, _ intrusionStartupCurrentTargetHealth, finish func() error) error {
	return finish()
}

func TestIntrusionCurrentCloseCompleteAndIdempotent(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	before, e := c.s.intrusionBackendHistoryImageRead()
	if e != nil {
		t.Fatal(e)
	}
	if e = intrusionBackendHistoryValidate(before); e == nil {
		t.Fatal("published terminal alone admitted")
	}
	if e = c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e != nil {
		t.Fatal("component close", e)
	}
	if e = c.s.confirmIntrusionStartupCurrentTargetPendingClosed(x.published); e != nil {
		t.Fatal(e)
	}
	if e = c.s.intrusionPendingAdmission(); e == nil {
		t.Fatal("security pending closure bypassed the still-active factory gate")
	}
	image, e := c.s.intrusionBackendHistoryImageRead()
	if e != nil {
		t.Fatal(e)
	}
	if e = intrusionBackendHistoryValidate(image); e != nil {
		t.Fatal(e)
	}
	records, e := intrusionStartupClosureImage(image, x.published.candidate.record, c.g, false, nil)
	if e != nil || !records.AuthPin.Exists || !records.ReceiptPin.Exists {
		t.Fatal("missing durable records", e)
	}
	for _, name := range intrusionStartupTerminalOriginalPaths(intrusionBackendOperationName(c.g)) {
		if !bytes.Equal(image.Data[name], before.Data[name]) || image.Pins[name] != before.Pins[name] {
			t.Fatal("old guard/fence/observer changed", name)
		}
	}
	inventory := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	noRead := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		t.Fatal("already closed replayed current native read")
		return intrusionStartupCurrentTargetHealth{}, nil
	}
	noFinal := func(context.Context, intrusionStartupCurrentTargetHealth, func() error) error {
		t.Fatal("already closed replayed final gate")
		return nil
	}
	if e = c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, noRead, noFinal); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(inventory, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("closed query rewrote original time or record")
	}
}

func TestIntrusionCurrentCloseRejectsUnknownAndIncompleteFinal(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	baseline := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	unknown := errors.New("private unknown current observation")
	noRead := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		return intrusionStartupCurrentTargetHealth{}, unknown
	}
	if e := c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, noRead, intrusionCurrentCloseComponentFinal); !errors.Is(e, unknown) {
		t.Fatal(e)
	}
	for _, mode := range []string{"native-unknown", "no-finish"} {
		t.Run(mode, func(t *testing.T) {
			final := func(context.Context, intrusionStartupCurrentTargetHealth, func() error) error {
				if mode == "native-unknown" {
					return unknown
				}
				return nil
			}
			if e := c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, final); e == nil {
				t.Fatal("incomplete final check reported closed")
			}
			if !reflect.DeepEqual(baseline, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
				t.Fatal("unknown check wrote authorization or removed pending")
			}
		})
	}
	bad := x.published
	bad.pin.Inode++
	if e := c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, bad, noRead, intrusionCurrentCloseComponentFinal); e == nil {
		t.Fatal("foreign published inode accepted")
	}
	if !reflect.DeepEqual(baseline, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("foreign identity changed source")
	}
}

func TestIntrusionCurrentClosePostUnlinkUnknownFinalizesOriginal(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	unknown := errors.New("private callback lost result after unlink; not Root death or TCP")
	final := func(_ context.Context, _ intrusionStartupCurrentTargetHealth, finish func() error) error {
		if e := finish(); e != nil {
			return e
		}
		return unknown
	}
	if e := c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, final); !errors.Is(e, unknown) {
		t.Fatal(e)
	}
	_, records, e := c.s.intrusionStartupClosingImage(c.g, x.published)
	if e != nil || !records.AuthPin.Exists || records.ReceiptPin.Exists {
		t.Fatal("unknown outcome not retained as incomplete", e)
	}
	if e = c.s.intrusionPendingAdmission(); e == nil {
		t.Fatal("missing pending without receipt opened mutation")
	}
	noRead := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		t.Fatal("authorized absent outcome replayed native query")
		return intrusionStartupCurrentTargetHealth{}, nil
	}
	noFinal := func(context.Context, intrusionStartupCurrentTargetHealth, func() error) error {
		t.Fatal("authorized absent outcome replayed native final")
		return nil
	}
	if e = c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, noRead, noFinal); e != nil {
		t.Fatal("explicit metadata-only finalization", e)
	}
	_, after, e := c.s.intrusionStartupClosingImage(c.g, x.published)
	if e != nil || after.AuthPin != records.AuthPin || !bytes.Equal(after.AuthRaw, records.AuthRaw) || !after.ReceiptPin.Exists {
		t.Fatal("original authorization replaced", e)
	}
	if e = c.s.confirmIntrusionStartupCurrentTargetPendingClosed(x.published); e != nil {
		t.Fatal(e)
	}
}

func TestIntrusionCurrentCloseMissingPendingWithoutAuthorityIsUnknown(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	root, e := c.s.intrusionJournalRoot()
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	// Explicit negative private filesystem fixture, never product recovery.
	if e = root.Remove(intrusionPendingName); e != nil {
		t.Fatal(e)
	}
	if e = hardeningJournalSync(root); e != nil {
		t.Fatal(e)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	if e = c.s.intrusionStartupCurrentTargetHistoryClosed(c.g.ID); e == nil {
		t.Fatal("terminal presence plus absent latch counted as closure")
	}
	if e = c.s.intrusionPendingAdmission(); e == nil {
		t.Fatal("unproven absence opened mutation")
	}
	if e = c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e == nil {
		t.Fatal("authorization reconstructed from missing pending")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("unknown absence fabricated closure or restored latch")
	}
}

func TestIntrusionCurrentCloseHistoryRejectsResealedRecords(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	if e := c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e != nil {
		t.Fatal(e)
	}
	image, e := c.s.intrusionBackendHistoryImageRead()
	if e != nil {
		t.Fatal(e)
	}
	prefix := intrusionStartupClosures + "/" + intrusionBackendOperationName(c.g) + "/"
	authName := prefix + intrusionStartupCloseAuthorizationLeaf
	receiptName := prefix + intrusionStartupCloseReceiptLeaf
	for _, kind := range []string{"missing-auth", "missing-receipt", "terminal-inode", "pending-inode", "manager", "generation", "one-nonce", "future-era", "receipt-auth-inode", "receipt-time", "unknown-file", "unknown-format"} {
		t.Run(kind, func(t *testing.T) {
			v := intrusionBackendHistoryImage{maps.Clone(image.Pins), maps.Clone(image.Data)}
			var a intrusionStartupCloseAuthorization
			var r intrusionStartupCloseReceipt
			json.Unmarshal(v.Data[authName], &a)
			json.Unmarshal(v.Data[receiptName], &r)
			put := func(name string, raw []byte) {
				p := v.Pins[name]
				p.Size, p.SHA256 = int64(len(raw)), hardeningJournalDigest(raw)
				v.Pins[name], v.Data[name] = p, raw
			}
			updateA, updateR := false, false
			switch kind {
			case "missing-auth":
				delete(v.Pins, authName)
				delete(v.Data, authName)
			case "missing-receipt":
				delete(v.Pins, receiptName)
				delete(v.Data, receiptName)
			case "terminal-inode":
				a.Terminal.Inode++
				updateA = true
			case "pending-inode":
				a.Pending.Inode++
				updateA = true
			case "manager":
				a.Observed.Manager = c.g.Startup.Manager
				updateA = true
			case "generation":
				a.Observed.Generation = c.g.Protection.BeforeGeneration
				updateA = true
			case "one-nonce":
				var w intrusionStartupCurrentRetirementTickets
				json.Unmarshal([]byte(a.Observed.CurrentTickets), &w)
				w.Samples[1].Nonce = w.Samples[0].Nonce
				raw, _ := json.Marshal(w)
				a.Observed.CurrentTickets = string(append(raw, '\n'))
				updateA = true
			case "future-era":
				a.Observed.At = "9999-01-01T00:00:00Z"
				updateA = true
			case "receipt-auth-inode":
				r.Authorization.Inode++
				updateR = true
			case "receipt-time":
				r.ClosedWallNS = 1
				updateR = true
			case "unknown-format":
				a.Format = 2
				updateA = true
			case "unknown-file":
				name := prefix + "unexpected.json"
				v.Pins[name] = v.Pins[receiptName]
				put(name, []byte("{}\n"))
			default:
				t.Fatal("unknown negative case", kind)
			}
			if updateA {
				raw, _ := json.Marshal(a)
				put(authName, append(raw, '\n'))
				r.Authorization = v.Pins[authName]
				r.Authorization.Label = intrusionStartupCloseAuthorizationLeaf
				updateR = true
			}
			if updateR {
				raw, _ := json.Marshal(r)
				put(receiptName, append(raw, '\n'))
			}
			if e := intrusionBackendHistoryValidate(v); e == nil {
				t.Fatal("resealed closure history accepted", kind)
			}
		})
	}
	if e = intrusionBackendHistoryValidateClosing(image, core.ID()); e == nil {
		t.Fatal("arbitrary closing identity granted exception")
	}
}

func TestIntrusionCurrentCloseForeignPendingIsNotRemoved(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	if e := c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e != nil {
		t.Fatal(e)
	}
	root, e := c.s.intrusionJournalRoot()
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	body := []byte("{private-other-pending")
	if e = root.WriteFile(intrusionPendingName, body, 0600); e != nil {
		t.Fatal(e)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	if e = c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e == nil {
		t.Fatal("foreign pending suppressed")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("foreign pending removed or repaired")
	}
}

func TestIntrusionCurrentCloseMigrationLaunchNeedsDurableClosure(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	launchRoot, e := c.s.intrusionMigrationWorkerRoot(true)
	if e != nil {
		t.Fatal(e)
	}
	defer launchRoot.Close()
	launch := intrusionMigrationLaunch{1, c.g.ID, intrusionBackendProgram{"/opt/panel/releases/0.1.0-dev.fixture/bin/panel-executor", strings.Repeat("a", 64)}, c.g.Startup.BootID, core.Now()}
	raw, e := json.Marshal(launch)
	if e != nil {
		t.Fatal(e)
	}
	raw = append(raw, '\n')
	if e = launchRoot.WriteFile(c.g.ID+".json", raw, 0600); e != nil {
		t.Fatal(e)
	}
	if got, body, e := c.s.intrusionMigrationLaunchRead(c.g.ID); e != nil || got != launch || !bytes.Equal(body, raw) {
		t.Fatal("private launch fixture is invalid", e)
	}
	if e = c.s.intrusionMigrationLaunchAdmission(); e == nil {
		t.Fatal("unclosed launch adopted new terminal before receipt")
	}
	if e = c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e != nil {
		t.Fatal("launch-aware closure", e)
	}
	if e = c.s.intrusionMigrationLaunchAdmission(); e != nil {
		t.Fatal("full exact closure did not release old launch latch", e)
	}
	if e = c.s.intrusionPendingAdmission(); e == nil {
		t.Fatal("historical launch completion bypassed the independent factory gate")
	}
}

func TestIntrusionCurrentCloseFixedNativeRefusesConstructedHost(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	final := func(ctx context.Context, h intrusionStartupCurrentTargetHealth, finish func() error) error {
		return c.s.withIntrusionStartupCurrentFinalNative(ctx, c.g, h, finish)
	}
	if e := c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(context.Background(), c.lock, c.g, c.guard, f.retired, x.published, f.read, final); e == nil {
		t.Fatal("fixed native gate accepted constructed scope")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("native refusal wrote authorization or closed pending")
	}
}
