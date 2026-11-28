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
	"testing"

	"local/panel/internal/core"
)

// Only private files are real here. Service, ticket and kernel evidence are
// constructed protocol fixtures, never installed or live-target qualification.
func intrusionLoadedTargetSteadyFixture(t *testing.T, metadata ...int) (*intrusionStartupFileControl, *os.Root, *os.Root, intrusionStartupProtectionModel, intrusionStartupRestartLedger, intrusionStartupTargetConsumptionRecords) {
	t.Helper()
	c, _, g, guard, ledger, records, _, _, live, _ := intrusionStartupLoadedTargetControlFixture(t, metadata...)
	for _, name := range intrusionStartupSteadyNames {
		if err := c.Publish(context.Background(), name); err != nil {
			t.Fatal(err)
		}
	}
	definition, _, err := intrusionBackendOpenPrivate(c.root, intrusionStartupDefinitionDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { definition.Close() })
	dir := t.TempDir()
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	native, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { native.Close() })
	plan, _ := intrusionBackendPlanDecode(g.Preparation, g.ID)
	current := plan.Observation
	current.FactoryFile, current.Configuration, current.EffectiveDump = live.Factory, live.Configuration, live.Dump
	spec := intrusionCurrentGateSpec{3, g.ID, g.Attempt, g.Protection.Control, hardeningJournalDigest(guard), plan.BootID, g.Startup.HandoffRoot, g.Startup.Manager,
		current.Legacy.Version, current.Legacy.Recipe, "987654", "123456", intrusionBackendProgram{"/usr/bin/panel-executor", core.Hash("constructed worker")},
		g.Protection.NetNS, g.Protection.IssuedBoottimeNS, g.Protection.IssuedBoottimeNS + intrusionCurrentGateLifetimeNS}
	module, _, _, err := renderIntrusionStartupGate(g, guard, current, spec)
	if err != nil {
		t.Fatal(err)
	}
	frame := intrusionCurrentFrame{Format: 1, ID: spec.ID, Attempt: spec.Attempt, Control: spec.Control, GuardSHA256: spec.GuardSHA256,
		ModuleSHA256: hardeningJournalDigest(module), Phase: "checked", Deadline: spec.DeadlineBoottimeNS, NetNS: spec.NetNS, PID: spec.Manager.PID, Start: spec.Manager.Start,
		Rows: []intrusionCurrentTicket{}, Wire: current.Timing}
	model, err := planIntrusionStartupProtection(g, guard, current, spec, frame.ModuleSHA256, frame)
	if err != nil {
		t.Fatal(err)
	}
	modelRaw, _ := intrusionBackendGuardEncode(model)
	create, err := intrusionStartupProtectionIntent(model, g.Protection.BeforeGeneration, core.ID(), g.StartedAt)
	if err != nil {
		t.Fatal(err)
	}
	createRaw, _ := intrusionBackendGuardEncode(create)
	origin := intrusionStartupProtectionOriginReceipt{1, hardeningJournalDigest(createRaw), 123, create.BeforeGeneration + 1, core.Hash("original native table"), core.Hash("original shape"), g.StartedAt}
	originRaw, _ := intrusionBackendGuardEncode(origin)
	ledger.Scope = intrusionStartupHandoffIdentity(g, guard, hardeningJournalDigest(modelRaw), hardeningJournalDigest(originRaw))
	ledger.Capsule.Scope, ledger.Capsule.Rows = ledger.Scope, []intrusionStartupBoundHandoffRow{}
	seal := func(v any) string { raw, _ := json.Marshal(v); return hardeningJournalDigest(append(raw, '\n')) }
	ledger.CapsulePin.SHA256 = seal(ledger.Capsule)
	ledger.Restart.CapsuleSHA = ledger.CapsulePin.SHA256
	ledger.RestartPin.SHA256 = seal(ledger.Restart)
	ledger.Claim.CapsuleSHA, ledger.Claim.RestartSHA = ledger.CapsulePin.SHA256, ledger.RestartPin.SHA256
	ledger.ClaimPin.SHA256 = seal(ledger.Claim)
	var decision intrusionStartupTargetDecision
	var accepted intrusionStartupTargetAcceptance
	var loaded intrusionStartupTargetLoaded
	if decodeIntrusionV2JSON(records.Raw[0], &decision) != nil || decodeIntrusionV2JSON(records.Raw[1], &accepted) != nil || decodeIntrusionV2JSON(records.Raw[2], &loaded) != nil {
		t.Fatal("constructed records")
	}
	accepted.ClaimSHA, accepted.Identity = ledger.ClaimPin.SHA256, ledger.Claim
	acceptedRaw, _ := intrusionStartupTargetCanonical(accepted)
	loaded.intrusionStartupTargetAcceptance.ClaimSHA, loaded.Identity = accepted.ClaimSHA, accepted.Identity
	loaded.AcceptedSHA = hardeningJournalDigest(acceptedRaw)
	loadedRaw, _ := intrusionStartupTargetCanonical(loaded)
	for i, raw := range [][]byte{records.Raw[0], acceptedRaw, loadedRaw} {
		records.Raw[i] = raw
		records.Pins[i].SHA256, records.Pins[i].Size = hardeningJournalDigest(raw), int64(len(raw))
	}
	coverage := intrusionStartupTargetCoverage{Format: 1, State: "current_loaded_target_observed", GuardSHA256: hardeningJournalDigest(guard), ClaimSHA256: ledger.ClaimPin.SHA256,
		DecisionSHA256: records.Pins[0].SHA256, AcceptedSHA256: records.Pins[1].SHA256, LoadedSHA256: records.Pins[2].SHA256, FactorySHA256: decision.FactoryRecordsSHA,
		Generation: create.BeforeGeneration + 2, PID: strconv.FormatUint(uint64(ledger.Claim.PID), 10), Start: strconv.FormatUint(ledger.Claim.Start, 10), ActiveAddresses: []string{},
		RulesetSHA256: core.Hash("constructed current kernel"), DirectorySHA256: core.Hash("constructed current directory")}
	intent := intrusionStartupTargetCleanupIntent{3, intrusionStartupTargetCleanupOperation, coverage.GuardSHA256, hardeningJournalDigest(createRaw), ledger.Scope.OriginSHA,
		origin.TableHandle, origin.TargetShapeSHA256, origin.TableRawSHA256, coverage, g.StartedAt}
	if err = validateIntrusionStartupTargetCleanupIntent(intent, create, createRaw, g, guard, ledger, records); err != nil {
		t.Fatal(err)
	}

	target, _, err := intrusionBackendOpenPrivate(definition, intrusionStartupTargetDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	for i, name := range intrusionStartupTargetRecordNames {
		if err = target.WriteFile(name, records.Raw[i], 0600); err != nil {
			t.Fatal(err)
		}
		records.Raw[i], records.Pins[i], err = intrusionRejoinRead(target, name, name, 32<<10)
		if err != nil {
			t.Fatal(err)
		}
	}
	// Pin changes are real private inodes; hashes of decision/acceptance/load
	// remain the same and are what the constructed cleanup coverage binds.
	for name, raw := range map[string][]byte{intrusionStartupProtectionIntentLeaf: createRaw, intrusionStartupProtectionOriginLeaf: originRaw} {
		if err = native.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	intentRaw, _ := intrusionBackendGuardEncode(intent)
	receipt := intrusionStartupProtectionCleanupReceipt{1, hardeningJournalDigest(intentRaw), "delete_acknowledged_absent", intent.Coverage.Generation + 1, core.Hash("constructed acknowledged absence"), intent.At}
	receiptRaw, _ := intrusionBackendGuardEncode(receipt)
	for name, raw := range map[string][]byte{intrusionStartupProtectionCleanupIntentLeaf: intentRaw, intrusionStartupProtectionCleanupReceiptLeaf: receiptRaw} {
		if err = native.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return c, definition, native, model, ledger, records
}

func TestIntrusionLoadedTargetSteadyPublicationResumesOriginalInodes(t *testing.T) {
	c, definition, native, model, ledger, records := intrusionLoadedTargetSteadyFixture(t)
	ctx := context.Background()
	calls := 0
	stopped := errors.New("private boundary interrupted after first exchange")
	err := c.publishLoadedTargetSteadyFiles(ctx, definition, native, model, ledger, records, func(context.Context) error {
		calls++
		if calls == 3 {
			return stopped
		}
		return nil
	})
	if !errors.Is(err, stopped) {
		t.Fatal("expected private interruption", err)
	}
	raw, err := definition.ReadFile(intrusionStartupSteadyLeaf)
	if err != nil {
		t.Fatal(err)
	}
	base, custody, err := c.loadedTargetSteadyBase(definition, native, model, ledger, records)
	if err != nil {
		t.Fatal(err)
	}
	if base.Format != 2 || base.TargetRecordsSHA256 == "" {
		t.Fatal("missing target-native custody binding")
	}
	pos, pin, err := c.steadyFilePositionForBase(definition, base)
	if err != nil || pos != 1 || !pin.Exists {
		t.Fatal("not exact launcher-first partial position", pos, err)
	}
	// A legacy base cannot adopt the new intent, even with the same claim/ACK.
	legacy, err := c.steadyIntentBase(ledger, custody.Native[3])
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = readIntrusionStartupSteadyIntent(definition, legacy); err == nil {
		t.Fatal("legacy reader adopted new target protocol")
	}
	again, err := c.s.openIntrusionStartupFileControl(c.lock, c.g, c.guard, false)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if err = again.publishLoadedTargetSteadyFiles(ctx, definition, native, model, ledger, records, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	after, err := definition.ReadFile(intrusionStartupSteadyLeaf)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("resume refreshed original intent", err)
	}
	pos, finalPin, err := again.steadyFilePositionForBase(definition, base)
	if err != nil || pos != 2 || finalPin != pin {
		t.Fatal("resume changed custody", pos, err)
	}
	for i, name := range intrusionStartupSteadyNames {
		slot, err := again.steadySlot(name)
		if err != nil {
			t.Fatal(err)
		}
		body, _, err := intrusionStartupReadTarget(slot.target, slot.targetLeaf)
		slot.Close()
		if err != nil || !bytes.Equal(body, intrusionStartupSteadyImages()[i].Data) {
			t.Fatal("not exact permanent file", name, err)
		}
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SystemRoot)
	if err = again.publishLoadedTargetSteadyFiles(ctx, definition, native, model, ledger, records, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SystemRoot)) {
		t.Fatal("completed read replayed exchange")
	}
}

func TestIntrusionLoadedTargetSteadyRejectsUnknownOrChangedEvidence(t *testing.T) {
	for _, kind := range []string{"missing-ack", "partial-ack", "legacy-cleanup", "changed-load", "missing-boundary", "boundary-failure", "same-bytes-new-ack-inode", "target-directory-replaced", "native-directory-replaced"} {
		t.Run(kind, func(t *testing.T) {
			c, definition, native, model, ledger, records := intrusionLoadedTargetSteadyFixture(t)
			calls := 0
			boundary := func(context.Context) error {
				calls++
				if kind == "boundary-failure" {
					return errors.New("private rejected current protection")
				}
				if kind == "same-bytes-new-ack-inode" && calls == 2 {
					raw, err := native.ReadFile(intrusionStartupProtectionCleanupReceiptLeaf)
					if err != nil {
						t.Fatal(err)
					}
					if err = native.WriteFile("replacement", raw, 0600); err != nil {
						t.Fatal(err)
					}
					if err = native.Rename("replacement", intrusionStartupProtectionCleanupReceiptLeaf); err != nil {
						t.Fatal(err)
					}
				}
				if (kind == "target-directory-replaced" || kind == "native-directory-replaced") && calls == 2 {
					path := filepath.Join(definition.Name(), intrusionStartupTargetDirectory)
					if kind == "native-directory-replaced" {
						path = native.Name()
					}
					if err := os.Rename(path, path+".retained"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { os.RemoveAll(path); os.Rename(path+".retained", path) })
				}
				return nil
			}
			switch kind {
			case "missing-ack":
				if err := native.Remove(intrusionStartupProtectionCleanupReceiptLeaf); err != nil {
					t.Fatal(err)
				}
			case "partial-ack":
				if err := native.WriteFile(intrusionStartupProtectionCleanupReceiptLeaf, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			case "legacy-cleanup":
				raw, err := native.ReadFile(intrusionStartupProtectionCleanupIntentLeaf)
				if err != nil {
					t.Fatal(err)
				}
				raw = bytes.Replace(raw, []byte(`"format": 3`), []byte(`"format": 2`), 1)
				if err = native.WriteFile(intrusionStartupProtectionCleanupIntentLeaf, raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "changed-load":
				records.Pins[2].SHA256 = core.Hash("other load")
			case "missing-boundary":
				boundary = nil
			}
			paths := [2]string{c.s.systemPath("/" + intrusionStartupLauncher), c.s.systemPath("/" + intrusionStartupDropIn)}
			before := [2][]byte{}
			for i, path := range paths {
				before[i], _ = os.ReadFile(path)
			}
			if err := c.publishLoadedTargetSteadyFiles(context.Background(), definition, native, model, ledger, records, boundary); err == nil {
				t.Fatal("unsafe target publication accepted")
			}
			for i, path := range paths {
				body, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(body, before[i]) {
					t.Fatal("rejection changed public startup file", err)
				}
			}
			if kind == "missing-ack" {
				if _, err := os.Lstat(filepath.Join(native.Name(), intrusionStartupProtectionCleanupReceiptLeaf)); !os.IsNotExist(err) {
					t.Fatal("invented ACK", err)
				}
			}
		})
	}
}
