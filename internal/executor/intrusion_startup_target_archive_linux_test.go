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
	"strconv"
	"strings"
	"testing"

	"local/panel/internal/core"
)

// The three trees, factory transaction and inode custody are actual private
// files. Native/service health and observer records are representative package
// fixtures. Their bytes are never executed or claimed as live qualification.
func intrusionTargetArchiveFixture(t *testing.T) (*intrusionStartupFileControl, *os.Root, func(context.Context) ([]byte, error)) {
	t.Helper()
	c, ledger, records := intrusionTargetFactoryOriginalsFixture(t)
	root, err := c.s.intrusionJournalRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	op := intrusionBackendOperationName(c.g)
	definition := filepath.Join(intrusionStartupFileDirectory, op, intrusionStartupDefinitionDirectory)
	native := filepath.Join(intrusionStartupProtectionDirectory, op, c.g.Protection.Control, "native")
	gate := filepath.Join(intrusionStartupGateDirectory, op, c.g.Protection.Control)
	for _, dir := range []string{native, gate} {
		if err = os.MkdirAll(filepath.Join(c.s.Config.SecurityDir, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	put := func(prefix, leaf string, body []byte) intrusionRejoinPin {
		t.Helper()
		if err := root.WriteFile(filepath.Join(prefix, leaf), body, 0600); err != nil {
			t.Fatal(err)
		}
		_, pin, err := intrusionRejoinRead(root, filepath.Join(prefix, leaf), leaf, intrusionBackendArmBytes)
		if err != nil {
			t.Fatal(err)
		}
		return pin
	}
	put(gate, "representative.bin", []byte{0, 0xff, 1, '\n'})
	files := intrusionStartupLoadedTargetFileState{Position: len(intrusionStartupSteadyNames)}
	files.Custody.Target = records.Pins
	for _, item := range []struct {
		name, label string
		dest        *intrusionRejoinPin
	}{{native, "native/", &files.Custody.NativeDirectory}, {filepath.Join(definition, intrusionStartupTargetDirectory), "target/", &files.Custody.TargetDirectory}} {
		dir, err := root.OpenRoot(item.name)
		if err != nil {
			t.Fatal(err)
		}
		*item.dest, err = intrusionStartupSteadyDirectoryPin(dir, item.label)
		dir.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	for i, name := range [4]string{intrusionStartupProtectionIntentLeaf, intrusionStartupProtectionOriginLeaf, intrusionStartupProtectionCleanupIntentLeaf, intrusionStartupProtectionCleanupReceiptLeaf} {
		files.Custody.Native[i] = put(native, name, []byte("representative original "+name+"\n"))
	}
	files.Files = put(definition, intrusionStartupSteadyLeaf, []byte("representative permanent file intent\n"))
	files.Load.pin = put(definition, intrusionStartupSteadyLoadIntentLeaf, []byte("representative load intent\n"))
	files.Load.ack = put(definition, intrusionStartupSteadyLoadAckLeaf, []byte("representative load ACK\n"))
	files.Load.observed = put(definition, intrusionStartupSteadyLoadObservedLeaf, []byte("representative observed definition\n"))
	factory, err := c.s.readIntrusionStartupTargetFactoryOriginals(context.Background(), c.g, c.guard, ledger, records)
	if err != nil {
		t.Fatal(err)
	}
	var decision intrusionStartupTargetDecision
	if decodeIntrusionV2JSON(records.Raw[0], &decision) != nil {
		t.Fatal("fixture target decision")
	}
	coverage := intrusionStartupTargetCoverage{Format: 1, State: "current_loaded_target_observed", GuardSHA256: hardeningJournalDigest(c.guard), ClaimSHA256: ledger.ClaimPin.SHA256,
		DecisionSHA256: records.Pins[0].SHA256, AcceptedSHA256: records.Pins[1].SHA256, LoadedSHA256: records.Pins[2].SHA256, FactorySHA256: decision.FactoryRecordsSHA,
		Generation: c.g.Protection.BeforeGeneration + 3, PID: strconv.FormatUint(uint64(ledger.Claim.PID), 10), Start: strconv.FormatUint(ledger.Claim.Start, 10), ActiveAddresses: []string{},
		RulesetSHA256: core.Hash("constructed rules"), DirectorySHA256: core.Hash("constructed directory")}
	health := intrusionStartupLoadedTargetSteadyHealth{coverage: coverage, files: files, factory: factory}
	arm := intrusionBackendArm{Format: 1, ID: c.g.ID, Attempt: c.g.Attempt, CreatedAt: c.g.StartedAt, Program: intrusionBackendProgram{"/opt/panel/bin/panel-executor", core.Hash("constructed observer")}, GuardSHA256: hardeningJournalDigest(c.guard), Guard: c.g}
	armRaw, err := intrusionBackendArmEncode(arm)
	if err != nil {
		t.Fatal(err)
	}
	witnesses := map[string][]byte{"arm.json": armRaw}
	for _, item := range []struct{ name, state string }{{"fence.json", "fenced"}, {"observation.json", "needs_attention"}} {
		body, err := intrusionBackendArmEncode(intrusionBackendObserverRecord{1, c.g.ID, c.g.Attempt, arm.GuardSHA256, arm.Program.SHA256, item.state, c.g.StartedAt})
		if err != nil {
			t.Fatal(err)
		}
		witnesses[item.name] = body
	}
	capture := func(ctx context.Context) ([]byte, error) {
		return intrusionStartupTargetArchiveImage(ctx, root, c.g, c.guard, ledger, records, health, witnesses)
	}
	return c, root, capture
}

func TestIntrusionTargetArchiveCombinesThreeTreesAndFactoryOriginals(t *testing.T) {
	c, root, capture := intrusionTargetArchiveFixture(t)
	raw, err := capture(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	image, err := intrusionStartupTargetArchiveDecode(raw)
	if err != nil || image.Format != 2 || len(image.Factory.Raw[3]) == 0 || !bytes.Equal(image.Guard, c.guard) {
		t.Fatal("lost complete source evidence", err)
	}
	label := intrusionStartupGateDirectory + "/" + intrusionBackendOperationName(c.g) + "/" + c.g.Protection.Control + "/representative.bin"
	if !bytes.Equal(image.Startup.Files[label], []byte{0, 0xff, 1, '\n'}) {
		t.Fatal("binary payload changed or was dropped")
	}
	again, err := capture(context.Background())
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal("archive snapshot includes refreshed health, time or generation", err)
	}
	// Snapshot capture must not publish or retire a source directory.
	if _, err = root.Lstat(intrusionStartupRetiredDirectory); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("capture retired original trees", err)
	}
	for _, kind := range []string{"legacy-format", "unknown-field", "extra-array-entry", "missing-tree", "extra-body", "wrong-digest", "duplicate-pin", "unsafe-mode", "other-attempt", "missing-loaded", "missing-native", "missing-permanent", "missing-witness", "other-guard", "factory-byte"} {
		t.Run(kind, func(t *testing.T) {
			var x intrusionStartupTargetArchive
			if json.Unmarshal(raw, &x) != nil {
				t.Fatal("fixture clone")
			}
			switch kind {
			case "legacy-format":
				x.Format = 1
			case "missing-tree":
				x.Startup.Entries = x.Startup.Entries[1:]
			case "extra-body":
				x.Startup.Files["unknown"] = []byte("unknown")
			case "wrong-digest":
				x.Startup.Entries[len(x.Startup.Entries)-1].SHA256 = core.Hash("other bytes")
			case "duplicate-pin":
				x.Startup.Entries = append(x.Startup.Entries, x.Startup.Entries[0])
			case "unsafe-mode":
				x.Startup.Entries[0].Mode = uint32(os.ModeDir | 0755)
			case "other-attempt":
				x.Startup.Attempt = core.ID()
			case "missing-loaded":
				x.Target.Pins[2].Exists = false
			case "missing-native":
				x.Custody.Native[3].Exists = false
			case "missing-permanent":
				x.Permanent[3].Exists = false
			case "missing-witness":
				delete(x.Witnesses, "fence.json")
			case "other-guard":
				x.Guard = append(x.Guard, '\n')
			case "factory-byte":
				x.Factory.Raw[0] = []byte("{}\n")
			}
			encoded, err := json.Marshal(x)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "unknown-field" {
				encoded = append([]byte(`{"unknown":1,`), encoded[1:]...)
			}
			if kind == "extra-array-entry" {
				original, _ := json.Marshal(x.Permanent)
				extra, _ := json.Marshal(x.Permanent[0])
				changed := append(append(append([]byte(nil), original[:len(original)-1]...), ','), extra...)
				changed = append(changed, ']')
				encoded = bytes.Replace(encoded, append([]byte(`"permanent":`), original...), append([]byte(`"permanent":`), changed...), 1)
			}
			if _, err = intrusionStartupTargetArchiveDecode(append(encoded, '\n')); err == nil {
				t.Fatal("incomplete or substituted archive accepted", kind)
			}
		})
	}
}

func TestIntrusionTargetArchiveRejectsShapeBeforeTypedAllocation(t *testing.T) {
	for _, raw := range []string{
		strings.Repeat("[", 26) + "0" + strings.Repeat("]", 26),
		"[" + strings.Repeat("{},", 512) + "{}]",
		"{" + strings.Repeat(`"x":0,`, 1024) + `"last":0}`,
		`{} {}`,
		`{"incomplete":[`,
	} {
		if intrusionStartupTargetArchiveJSONShape([]byte(raw)) == nil {
			t.Fatal("unbounded or partial JSON reached typed allocation")
		}
	}
}

func TestIntrusionTargetArchivePublicationResumesOriginalWithoutReplacing(t *testing.T) {
	c, root, capture := intrusionTargetArchiveFixture(t)
	archive, _, err := intrusionBackendOpenPrivate(root, intrusionStartupArchiveDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	ctx := context.Background()
	unknown := errors.New("constructed unknown current health")
	count := 0
	stop := func(ctx context.Context) ([]byte, error) {
		count++
		if count == 2 {
			return nil, unknown
		}
		return capture(ctx)
	}
	if _, err = publishIntrusionStartupTargetArchive(ctx, archive, c.g, stop); !errors.Is(err, unknown) || count != 2 {
		t.Fatal("unknown publication boundary retried", count, err)
	}
	name := intrusionBackendOperationName(c.g) + ".json"
	if _, err = archive.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pre-link interruption published evidence", err)
	}
	count = 0
	postLink := func(ctx context.Context) ([]byte, error) {
		count++
		if count == 3 {
			return nil, unknown
		}
		return capture(ctx)
	}
	if _, err = publishIntrusionStartupTargetArchive(ctx, archive, c.g, postLink); !errors.Is(err, unknown) || count != 3 {
		t.Fatal("post-link unknown was retried or treated as success", count, err)
	}
	beforeRaw, beforePin, err := intrusionRejoinRead(archive, name, name, intrusionStartupArchiveBytes)
	if err != nil || !beforePin.Exists {
		t.Fatal("post-link original evidence lost", err)
	}
	result, err := publishIntrusionStartupTargetArchive(ctx, archive, c.g, capture)
	if err != nil || result.pin != beforePin {
		t.Fatal("explicit continuation replaced original archive", err)
	}
	againRaw, againPin, err := intrusionRejoinRead(archive, name, name, intrusionStartupArchiveBytes)
	if err != nil || againPin != beforePin || !bytes.Equal(againRaw, beforeRaw) {
		t.Fatal("original archive metadata or bytes refreshed", err)
	}
	// Existing partial data is retained, never repaired from a fresh snapshot.
	if err = archive.WriteFile(name, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = publishIntrusionStartupTargetArchive(ctx, archive, c.g, capture); err == nil {
		t.Fatal("partial existing archive repaired")
	}
	got, _ := archive.ReadFile(name)
	if !bytes.Equal(got, []byte("{")) {
		t.Fatal("partial historical data changed")
	}
}

func TestIntrusionTargetArchiveUnknownSourceCannotPublish(t *testing.T) {
	c, root, capture := intrusionTargetArchiveFixture(t)
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	_, err := publishIntrusionStartupTargetArchive(context.Background(), root, c.g, nil)
	if err == nil || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("missing fixed reader changed source")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	_, err = publishIntrusionStartupTargetArchive(ctx, root, c.g, func(ctx context.Context) ([]byte, error) { called = true; return capture(ctx) })
	if err == nil || called {
		t.Fatal("cancelled source dispatched a read")
	}
}
