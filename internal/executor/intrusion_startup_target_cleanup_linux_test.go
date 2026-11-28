//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"local/panel/internal/core"
)

// These are constructed handoff/load/kernel records, not a live Jail or ACK.
func intrusionTargetCleanupFixture(t *testing.T) (intrusionBackendGuard, []byte, intrusionStartupRestartLedger, intrusionStartupTargetConsumptionRecords, intrusionStartupProtectionCreateIntent, []byte, intrusionStartupTargetCleanupIntent) {
	t.Helper()
	_, g, guard, ledger, records, a, b, live, kernel := intrusionStartupLoadedTargetFixture(t)
	coverage, err := qualifyIntrusionStartupLoadedTargetPair(g, guard, ledger, records, a, b, live, live, kernel, kernel, 42)
	if err != nil {
		t.Fatal(err)
	}
	d, err := intrusionStartupTargetDecisionDecode(records.Raw[0], g, guard)
	if err != nil {
		t.Fatal(err)
	}
	coverage.FactorySHA256 = d.FactoryRecordsSHA
	create := intrusionStartupProtectionCreateIntent{1, "create-original-startup-protection", g.ID, g.Attempt, ledger.Scope.Control,
		hardeningJournalDigest(guard), core.Hash("constructed module"), core.Hash("compact model digest differs from model file digest"), ledger.Scope.BootID, ledger.Scope.NetNS,
		g.Protection.BeforeGeneration, core.ID(), g.StartedAt}
	raw, _ := intrusionBackendGuardEncode(create)
	i := intrusionStartupTargetCleanupIntent{3, intrusionStartupTargetCleanupOperation, hardeningJournalDigest(guard), hardeningJournalDigest(raw), ledger.Scope.OriginSHA,
		123, core.Hash("original temporary shape"), core.Hash("original raw table"), coverage, g.StartedAt}
	return g, guard, ledger, records, create, raw, i
}

func TestIntrusionStartupTargetCleanupRequiresCompleteLoadedIdentity(t *testing.T) {
	g, guard, ledger, records, create, raw, original := intrusionTargetCleanupFixture(t)
	if err := validateIntrusionStartupTargetCleanupIntent(original, create, raw, g, guard, ledger, records); err != nil {
		t.Fatal(err)
	}
	changedGuard := g
	changedProtection := *g.Protection
	changedProtection.BeforeGeneration--
	changedGuard.Protection = &changedProtection
	if err := qualifyIntrusionStartupTargetCleanupCoverage(changedGuard, guard, ledger, records, original.Coverage); err == nil {
		t.Fatal("mixed in-memory guard accepted with original raw guard")
	}
	encoded, _ := intrusionBackendGuardEncode(original)
	for _, kind := range []string{"legacy-format", "legacy-operation", "wrong-guard", "wrong-create", "wrong-origin", "zero-handle", "unknown-shape", "old-generation", "nil-addresses", "duplicate-address", "unloaded", "missing-loaded", "other-claim", "other-pid", "other-factory", "mutation-authority", "nonempty-no-target", "mapped-address", "changed-create-argument"} {
		t.Run(kind, func(t *testing.T) {
			var i intrusionStartupTargetCleanupIntent
			if json.Unmarshal(encoded, &i) != nil {
				t.Fatal("fixture")
			}
			c := create
			switch kind {
			case "legacy-format":
				i.Format = 2
			case "legacy-operation":
				i.Operation = intrusionStartupReplacementCleanupOperation
			case "wrong-guard":
				i.GuardSHA256 = core.Hash("other")
			case "wrong-create":
				i.CreateIntentSHA256 = core.Hash("other")
			case "wrong-origin":
				i.OriginSHA256 = core.Hash("other")
			case "zero-handle":
				i.TableHandle = 0
			case "unknown-shape":
				i.TargetShapeSHA256 = "unknown"
			case "old-generation":
				i.Coverage.Generation = create.BeforeGeneration
			case "nil-addresses":
				i.Coverage.ActiveAddresses = nil
			case "duplicate-address":
				i.Coverage.ActiveAddresses = []string{"127.0.0.3", "127.0.0.3"}
			case "unloaded":
				i.Coverage.State = "current_target_observed"
			case "missing-loaded":
				i.Coverage.LoadedSHA256 = ""
			case "other-claim":
				i.Coverage.ClaimSHA256 = core.Hash("other")
			case "other-pid":
				i.Coverage.PID = "5678"
			case "other-factory":
				i.Coverage.FactorySHA256 = core.Hash("other")
			case "mutation-authority":
				i.Coverage.MutationAuthorized = true
			case "nonempty-no-target":
				i.Coverage.TargetPresent = false
				i.Coverage.TargetPolicySHA256 = ""
			case "mapped-address":
				i.Coverage.ActiveAddresses = []string{"::ffff:127.0.0.3"}
			case "changed-create-argument":
				c.Nonce = core.ID()
			}
			if err := validateIntrusionStartupTargetCleanupIntent(i, c, raw, g, guard, ledger, records); err == nil {
				t.Fatal("detached cleanup proof admitted", kind)
			}
		})
	}
	for _, present := range []bool{true, false} {
		i := original
		i.Coverage.ActiveAddresses = []string{}
		i.Coverage.TargetPresent = present
		if !present {
			i.Coverage.TargetPolicySHA256 = ""
		}
		if err := validateIntrusionStartupTargetCleanupIntent(i, create, raw, g, guard, ledger, records); err != nil {
			t.Fatal("empty current target wrongly requires an invented table", err)
		}
	}
}

func TestIntrusionStartupTargetCleanupReaderPreservesHistoryAndRejectsLegacy(t *testing.T) {
	g, guard, ledger, records, create, raw, i := intrusionTargetCleanupFixture(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	encoded, _ := intrusionBackendGuardEncode(i)
	if err = r.WriteFile(intrusionStartupProtectionCleanupIntentLeaf, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	_, pin, err := readIntrusionStartupTargetCleanupIntent(r, create, raw, g, guard, ledger, records)
	if err != nil || !pin.Exists {
		t.Fatal(err)
	}
	_, again, err := readIntrusionStartupTargetCleanupIntent(r, create, raw, g, guard, ledger, records)
	if err != nil || again != pin {
		t.Fatal("query refreshed original record", err)
	}
	if _, _, err = readIntrusionStartupReplacementCleanupIntent(r, create, raw, ledger.Scope, ledger.ClaimPin.SHA256); err == nil {
		t.Fatal("legacy cleanup reader adopted loaded-target protocol")
	}
	for _, body := range [][]byte{[]byte("{"), append(bytes.Clone(encoded), '\n'), bytes.Replace(encoded, []byte(`"format": 3`), []byte(`"format": 2`), 1)} {
		if err = r.WriteFile(intrusionStartupProtectionCleanupIntentLeaf, body, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err = readIntrusionStartupTargetCleanupIntent(r, create, raw, g, guard, ledger, records); err == nil {
			t.Fatal("partial/noncanonical/legacy record accepted")
		}
		actual, _ := r.ReadFile(intrusionStartupProtectionCleanupIntentLeaf)
		if !bytes.Equal(actual, body) {
			t.Fatal("rejected record repaired or overwritten")
		}
	}
}

func intrusionTargetCleanupAbsentFixture(g intrusionBackendGuard, i intrusionStartupTargetCleanupIntent, generation uint32) intrusionStartupProtectionOriginSnapshot {
	raw := []byte("constructed ENOENT native request/reply evidence")
	return intrusionStartupProtectionOriginSnapshot{Table: intrusionStartupProtectionTableProof{Format: 1, IntentSHA256: i.CreateIntentSHA256, Table: g.Protection.Table,
		NetNS: g.Protection.NetNS, Generation: generation, RawSHA256: hardeningJournalDigest(raw), AbsenceConfirmed: true}, NativeTable: raw}
}

func TestIntrusionStartupTargetCleanupAbsenceNeverInventsDeleteACK(t *testing.T) {
	g, _, _, _, _, _, i := intrusionTargetCleanupFixture(t)
	for _, acknowledged := range []bool{false, true} {
		for _, kind := range []string{"adjacent", "later", "same-generation", "wrong-table", "wrong-netns", "old-handle", "other-create", "partial-native", "wrong-claim", "changed-load", "present"} {
			t.Run(strconv.FormatBool(acknowledged)+"/"+kind, func(t *testing.T) {
				coverage := i.Coverage
				coverage.Generation++
				snapshot := intrusionTargetCleanupAbsentFixture(g, i, coverage.Generation)
				switch kind {
				case "later":
					coverage.Generation++
					snapshot.Table.Generation++
				case "same-generation":
					coverage.Generation--
					snapshot.Table.Generation--
				case "wrong-table":
					snapshot.Table.Table = "other"
				case "wrong-netns":
					snapshot.Table.NetNS++
				case "old-handle":
					snapshot.Table.Handle = i.TableHandle
				case "other-create":
					snapshot.Table.IntentSHA256 = core.Hash("other")
				case "partial-native":
					snapshot.NativeTable = []byte("short")
					snapshot.Table.RawSHA256 = hardeningJournalDigest(snapshot.NativeTable)
				case "wrong-claim":
					coverage.ClaimSHA256 = core.Hash("other")
				case "changed-load":
					coverage.LoadedSHA256 = core.Hash("other")
				case "present":
					snapshot.Table.Present = true
				}
				err := verifyIntrusionStartupTargetCleanupAbsence(g, i, coverage, snapshot, acknowledged)
				want := kind == "adjacent" || kind == "later" && acknowledged
				if (err == nil) != want {
					t.Fatal(kind, acknowledged, err)
				}
			})
		}
	}
}

// Build a complete private model and records for the controller's existing-
// intent branch. Runtime/native evidence remains constructed. fd=-1 makes a
// successful read-only result impossible if the controller attempts dispatch.
func TestIntrusionStartupTargetCleanupExistingIntentDoesNotDispatch(t *testing.T) {
	_, g, guard, ledger, records, _, _, live, _ := intrusionStartupLoadedTargetFixture(t)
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
	for _, scenario := range []struct {
		name                     string
		acknowledged, substitute bool
	}{{"unknown-ack", false, false}, {"known-ack", true, false}, {"directory-replaced", false, true}} {
		t.Run(scenario.name, func(t *testing.T) {
			acknowledged := scenario.acknowledged
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			r, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			intentRaw, _ := intrusionBackendGuardEncode(intent)
			for name, raw := range map[string][]byte{intrusionStartupProtectionIntentLeaf: createRaw, intrusionStartupProtectionOriginLeaf: originRaw, intrusionStartupProtectionCleanupIntentLeaf: intentRaw} {
				if err = r.WriteFile(name, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			current := coverage
			current.Generation++
			snapshot := intrusionTargetCleanupAbsentFixture(g, intent, current.Generation)
			if acknowledged {
				receipt := intrusionStartupProtectionCleanupReceipt{1, hardeningJournalDigest(intentRaw), "delete_acknowledged_absent", current.Generation, snapshot.Table.RawSHA256, g.StartedAt}
				raw, _ := intrusionBackendGuardEncode(receipt)
				if err = r.WriteFile(intrusionStartupProtectionCleanupReceiptLeaf, raw, 0600); err != nil {
					t.Fatal(err)
				}
				current.Generation++
				snapshot = intrusionTargetCleanupAbsentFixture(g, intent, current.Generation)
			}
			before := intrusionUpgradeInventory(t, dir)
			calls := 0
			observer := func(_ context.Context, allowAbsent bool) (intrusionStartupTargetCoverage, intrusionStartupProtectionOriginSnapshot, error) {
				calls++
				if !allowAbsent || calls != 1 {
					t.Fatal("existing intent retried dispatch observation")
				}
				if scenario.substitute {
					if err := os.Rename(dir, dir+".retained"); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { os.RemoveAll(dir); os.Rename(dir+".retained", dir) })
					if err := os.Mkdir(dir, 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, "administrator-sentinel"), []byte("keep"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return current, snapshot, nil
			}
			c := &intrusionNftCAS{fd: -1, ns: ledger.Scope.NetNS}
			err = c.recoverStartupLoadedTargetCleanup(context.Background(), r, model, ledger, records, observer)
			if (err == nil) == scenario.substitute {
				t.Fatal("wrong directory custody result", err)
			}
			original := dir
			if scenario.substitute {
				original += ".retained"
				data, err := os.ReadFile(filepath.Join(dir, "administrator-sentinel"))
				if err != nil || string(data) != "keep" {
					t.Fatal("replacement directory was changed", err)
				}
			}
			after := intrusionUpgradeInventory(t, original)
			unchanged := reflect.DeepEqual(before, after)
			if scenario.substitute {
				// The test itself moved the directory (changing its own ctime
				// and absolute name); every original child must remain exact.
				unchanged = len(before) == len(after)
				for name, value := range before {
					relative, err := filepath.Rel(dir, name)
					if err != nil || relative != "." && after[filepath.Join(original, relative)] != value {
						unchanged = false
					}
				}
			}
			if calls != 1 || !unchanged {
				t.Fatal("query mutated original records")
			}
			if !acknowledged {
				if _, err = os.Lstat(filepath.Join(original, intrusionStartupProtectionCleanupReceiptLeaf)); !os.IsNotExist(err) {
					t.Fatal("current absence invented historical ACK", err)
				}
			}
		})
	}
}
