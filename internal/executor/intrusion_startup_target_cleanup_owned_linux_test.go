//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"
)

const intrusionM646QA = "/var/lib/panel-m554-qa/m646-native-target-cleanup-v2"
const intrusionM646Boot = "c0bd13fc-4269-433e-bfb7-e02aed80ef13"

// Native packets/temporary table are REAL, but the old process, target load
// and runtime coverage below are constructed. No real Fail2ban/Root switch.
func intrusionM646Model(t *testing.T, generation uint32) (intrusionStartupProtectionModel, intrusionStartupRestartLedger, intrusionStartupTargetConsumptionRecords) {
	t.Helper()
	_, g, _, ledger, records, _, _, live, _ := intrusionStartupLoadedTargetFixture(t)
	plan, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	plan.BootID = intrusionM646Boot
	plan, err = intrusionBackendPlanDerive(plan)
	if err != nil {
		t.Fatal(err)
	}
	g.Preparation, err = intrusionBackendGuardEncode(plan)
	if err != nil {
		t.Fatal(err)
	}
	g.Startup.BootID, g.Startup.PreparationSHA256 = plan.BootID, hardeningJournalDigest(g.Preparation)
	g.Protection.NetNS, g.Protection.BeforeGeneration = intrusionTargetNetNS(), generation
	now, err := intrusionCurrentClock()
	if err != nil {
		t.Fatal(err)
	}
	g.Protection.IssuedBoottimeNS, g.Protection.RecoveryDeadlineBoottimeNS = now, now+intrusionStartupProtectionRecoveryNS
	g, err = intrusionBackendGuardDerive(g)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := intrusionBackendGuardEncode(g)
	if err != nil {
		t.Fatal(err)
	}
	current := plan.Observation
	current.FactoryFile, current.Configuration, current.EffectiveDump = live.Factory, live.Configuration, live.Dump
	program, err := intrusionBackendProgramRead(intrusionM646QA+"/executor.test", false)
	if err != nil {
		t.Fatal(err)
	}
	proc, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	process, err := parseProcStat(os.Getpid(), string(proc), uint64(os.Getpagesize()))
	if err != nil {
		t.Fatal(err)
	}
	spec := intrusionCurrentGateSpec{3, g.ID, g.Attempt, g.Protection.Control, hardeningJournalDigest(guard), plan.BootID, g.Startup.HandoffRoot, g.Startup.Manager,
		current.Legacy.Version, current.Legacy.Recipe, strconv.Itoa(os.Getpid()), strconv.FormatUint(process.StartTime, 10), program,
		g.Protection.NetNS, now, now + intrusionCurrentGateLifetimeNS}
	module, _, _, err := renderIntrusionStartupGate(g, guard, current, spec)
	if err != nil {
		t.Fatal(err)
	}
	frame := intrusionCurrentFrame{Format: 1, ID: spec.ID, Attempt: spec.Attempt, Control: spec.Control, GuardSHA256: spec.GuardSHA256,
		ModuleSHA256: hardeningJournalDigest(module), Phase: "checked", Deadline: spec.DeadlineBoottimeNS, NetNS: spec.NetNS, PID: spec.Manager.PID, Start: spec.Manager.Start,
		Rows: []intrusionCurrentTicket{}, Wire: current.Timing}
	model, err := planIntrusionStartupProtection(g, guard, current, spec, frame.ModuleSHA256, frame)
	if err != nil || len(model.Rows) != 0 {
		t.Fatal("fixed empty private kernel model", err)
	}
	return model, ledger, records
}

func intrusionM646Bind(t *testing.T, model intrusionStartupProtectionModel, ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords, originRaw []byte, directory string) (intrusionStartupRestartLedger, intrusionStartupTargetConsumptionRecords, intrusionStartupTargetCoverage) {
	t.Helper()
	g, err := intrusionBackendGuardDecode(model.Guard)
	if err != nil {
		t.Fatal(err)
	}
	modelRaw, _ := intrusionBackendGuardEncode(model)
	ledger.Scope = intrusionStartupHandoffIdentity(g, model.Guard, hardeningJournalDigest(modelRaw), hardeningJournalDigest(originRaw))
	ledger.Capsule.Scope, ledger.Capsule.Rows = ledger.Scope, []intrusionStartupBoundHandoffRow{}
	seal := func(v any) string { raw, _ := json.Marshal(v); return hardeningJournalDigest(append(raw, '\n')) }
	ledger.CapsulePin.SHA256 = seal(ledger.Capsule)
	ledger.Restart.ArmedBoottime = ledger.Scope.IssuedBoottime + 1
	ledger.Restart.CapsuleSHA = ledger.CapsulePin.SHA256
	ledger.RestartPin.SHA256 = seal(ledger.Restart)
	ledger.Claim.BootID, ledger.Claim.NetNS = ledger.Scope.BootID, ledger.Scope.NetNS
	ledger.Claim.CapsuleSHA, ledger.Claim.RestartSHA = ledger.CapsulePin.SHA256, ledger.RestartPin.SHA256
	ledger.ClaimPin.SHA256 = seal(ledger.Claim)
	var old intrusionStartupTargetDecision
	if decodeIntrusionV2JSON(records.Raw[0], &old) != nil {
		t.Fatal("source decision fixture")
	}
	spec, err := intrusionStartupTargetSpecFor(g)
	if err != nil {
		t.Fatal(err)
	}
	at := ledger.Scope.IssuedBoottime + 2
	decision := intrusionStartupTargetDecision{1, "load-original-nftables-target-v1", g.ID, g.Attempt, hardeningJournalDigest(model.Guard), spec.PreparationSHA,
		old.FactoryRecordsSHA, old.Factory, spec.PolicySHA, spec.RecipeSHA, ledger.Scope.BootID, ledger.Scope.NetNS, at, ledger.Scope.Deadline}
	if err = os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	put := func(i int, value any) {
		raw, err := intrusionStartupTargetCanonical(value)
		if err != nil {
			t.Fatal(err)
		}
		name := intrusionStartupTargetRecordNames[i]
		if err = intrusionBackendExclusiveWrite(r, name, raw); err != nil {
			t.Fatal(err)
		}
		records.Raw[i], records.Pins[i], err = intrusionRejoinRead(r, name, name, 32<<10)
		if err != nil {
			t.Fatal(err)
		}
	}
	put(0, decision)
	wall := time.Now().UnixNano()
	accepted := intrusionStartupTargetAcceptance{1, "accepted", records.Pins[0].SHA256, ledger.ClaimPin.SHA256, ledger.Claim, at + 1, wall}
	put(1, accepted)
	loaded := intrusionStartupTargetLoaded{accepted, records.Pins[1].SHA256, decision.Factory, spec.RecipeSHA}
	loaded.State, loaded.Boottime = "loaded", at+2
	put(2, loaded)
	if _, err = qualifyIntrusionStartupTargetConsumptionRecords(g, model.Guard, ledger, records); err != nil {
		t.Fatal(err)
	}
	coverage := intrusionStartupTargetCoverage{Format: 1, State: "current_loaded_target_observed", GuardSHA256: hardeningJournalDigest(model.Guard), ClaimSHA256: ledger.ClaimPin.SHA256,
		DecisionSHA256: records.Pins[0].SHA256, AcceptedSHA256: records.Pins[1].SHA256, LoadedSHA256: records.Pins[2].SHA256, FactorySHA256: decision.FactoryRecordsSHA,
		PID: strconv.FormatUint(uint64(ledger.Claim.PID), 10), Start: strconv.FormatUint(ledger.Claim.Start, 10), ActiveAddresses: []string{}}
	return ledger, records, coverage
}

func TestOwnedM646LoadedTargetCleanup(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M646_NATIVE") != "private-target-cleanup" {
		t.Skip("fixed private native QA only")
	}
	host, _ := os.Hostname()
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	machine, _ := os.ReadFile("/etc/machine-id")
	exe, _ := os.Executable()
	if host != "lima-panel-candidate-m554-debian12" || string(boot) != intrusionM646Boot+"\n" || os.Geteuid() != 0 || exe != intrusionM646QA+"/executor.test" ||
		hardeningJournalDigest(machine) != "1f15d8c88c9967972933516caba5ef4b190965436b18663a7f977d8723d3da46" {
		t.Fatal("wrong original machine/boot/program")
	}
	q, err := os.OpenRoot(intrusionM646QA)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	var input struct {
		Boot          string `json:"boot"`
		HostNetNS     uint64 `json:"host_netns"`
		ProgramSHA256 string `json:"program_sha256"`
	}
	inputRaw, _, err := intrusionRejoinRead(q, "input.json", "input.json", 8192)
	if err != nil || json.Unmarshal(inputRaw, &input) != nil || input.Boot != intrusionM646Boot || input.HostNetNS == 0 || input.HostNetNS == intrusionTargetNetNS() {
		t.Fatal("fixed private input", err)
	}
	// The independent parent checks /proc/1 and this worker's actual namespace
	// before acknowledging ready.json. The child lacks SYS_PTRACE/SYS_ADMIN;
	// do not widen it merely to repeat that parent's protected-proc read.
	program, err := intrusionBackendProgramRead(exe, false)
	if err != nil || program.SHA256 != input.ProgramSHA256 {
		t.Fatal("original program changed", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	put := func(t *testing.T, root *os.Root, name string, value any) {
		t.Helper()
		raw, err := intrusionBackendGuardEncode(value)
		if err == nil {
			err = intrusionBackendExclusiveWrite(root, name, raw)
		}
		if err != nil {
			t.Fatal(name, err)
		}
	}
	stat, _ := os.ReadFile("/proc/self/stat")
	process, err := parseProcStat(os.Getpid(), string(stat), uint64(os.Getpagesize()))
	if err != nil {
		t.Fatal(err)
	}
	ready := map[string]any{"pid": os.Getpid(), "start_ticks": process.StartTime, "boot": intrusionM646Boot, "host_netns": input.HostNetNS, "netns": intrusionTargetNetNS(), "program_sha256": program.SHA256, "invocation": os.Getenv("INVOCATION_ID")}
	put(t, q, "ready.json", ready)
	deadline := time.Now().Add(8 * time.Second)
	acknowledged := false
	for time.Now().Before(deadline) {
		raw, pin, err := intrusionRejoinRead(q, "observer-ack.json", "observer-ack.json", 8192)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if pin.Exists {
			var ack map[string]any
			want, _ := json.Marshal(ready)
			if json.Unmarshal(raw, &ack) != nil || !bytes.Equal(mustM646JSON(t, ack), want) {
				t.Fatal("independent observer identity mismatch")
			}
			acknowledged = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !acknowledged {
		t.Fatal("independent live budget/namespace observer missing")
	}
	connect := func(t *testing.T) *intrusionNftCAS {
		t.Helper()
		c, err := openIntrusionNftCAS()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		if c.ns == input.HostNetNS || c.ns != intrusionTargetNetNS() {
			t.Fatal("native socket left the private namespace")
		}
		return c
	}
	generation := func(t *testing.T, c *intrusionNftCAS) uint32 {
		t.Helper()
		n, err := c.generation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	empty := func(t *testing.T) {
		t.Helper()
		for _, directory := range []bool{false, true} {
			raw, err := readIntrusionStartupShapeJSON(ctx, directory)
			objects, parseErr := intrusionStartupShapeDocument(raw)
			if err != nil || parseErr != nil {
				t.Fatal(err, parseErr)
			}
			for _, object := range objects {
				if len(object) != 1 || object["metainfo"] == nil {
					t.Fatal("private kernel not empty")
				}
			}
		}
	}
	empty(t)
	results := []map[string]any{}
	for _, phase := range []string{"known", "saved-before-delete", "after-delete-observation-failed"} {
		if !t.Run(phase, func(t *testing.T) {
			caseDir := filepath.Join(intrusionM646QA, phase)
			if err := os.Mkdir(caseDir, 0700); err != nil {
				t.Fatal(err)
			}
			caseRoot, err := os.OpenRoot(caseDir)
			if err != nil {
				t.Fatal(err)
			}
			defer caseRoot.Close()
			if err := os.Mkdir(filepath.Join(caseDir, "native"), 0700); err != nil {
				t.Fatal(err)
			}
			native, err := os.OpenRoot(filepath.Join(caseDir, "native"))
			if err != nil {
				t.Fatal(err)
			}
			defer native.Close()
			c := connect(t)
			before := generation(t, c)
			model, ledger, records := intrusionM646Model(t, before)
			put(t, caseRoot, "model.json", model)
			create, err := prepareIntrusionStartupProtectionIntent(native, model, before)
			if err != nil {
				t.Fatal(err)
			}
			created, err := c.createStartupProtectionOrigin(ctx, model, create)
			if err != nil || created != before+1 {
				t.Fatal(created, err)
			}
			origin, err := c.observeStartupProtectionOrigin(ctx, native, model, created)
			if err == nil {
				err = recordIntrusionStartupProtectionOrigin(native, model, create, created, origin)
			}
			if err != nil {
				t.Fatal(err)
			}
			originRaw, err := native.ReadFile(intrusionStartupProtectionOriginLeaf)
			if err != nil {
				t.Fatal(err)
			}
			ledger, records, base := intrusionM646Bind(t, model, ledger, records, originRaw, filepath.Join(caseDir, "target-records"))
			put(t, caseRoot, "ledger.json", ledger)
			put(t, caseRoot, "original-origin.json", origin)
			observer := func(socket *intrusionNftCAS, interrupt bool) intrusionStartupTargetCleanupObserver {
				calls := 0
				return func(ctx context.Context, allowAbsent bool) (coverage intrusionStartupTargetCoverage, snapshot intrusionStartupProtectionOriginSnapshot, err error) {
					calls++
					if interrupt && (phase == "saved-before-delete" && calls == 2 || phase == "after-delete-observation-failed" && allowAbsent) {
						return coverage, snapshot, errors.New("explicit private QA observation interruption")
					}
					n, err := socket.generation(ctx)
					if err != nil {
						return coverage, snapshot, err
					}
					snapshot, err = socket.observeStartupProtectionOrigin(ctx, native, model, n)
					if err != nil {
						return coverage, snapshot, err
					}
					var full, directory []byte
					if snapshot.Table.Present {
						matched, err := verifyIntrusionStartupProtectionOriginReceipt(native, model, create, snapshot)
						if err != nil || !matched {
							return coverage, snapshot, fmt.Errorf("original source changed: %v", err)
						}
						full, directory = snapshot.Shape.RemainingRuleset, snapshot.Shape.RemainingDirectory
					} else if allowAbsent && snapshot.Table.AbsenceConfirmed {
						full, err = readIntrusionStartupShapeJSON(ctx, false)
						if err == nil {
							directory, err = readIntrusionStartupShapeJSON(ctx, true)
						}
					} else {
						return coverage, snapshot, errors.New("unexpected original table absence")
					}
					if err != nil {
						return coverage, snapshot, err
					}
					for _, body := range [][]byte{full, directory} {
						objects, err := intrusionStartupShapeDocument(body)
						if err != nil {
							return coverage, snapshot, err
						}
						for _, object := range objects {
							if len(object) != 1 || object["metainfo"] == nil {
								return coverage, snapshot, errors.New("unexpected private non-owned kernel object")
							}
						}
					}
					coverage = base // Deliberately constructed load/runtime portion.
					coverage.Generation, coverage.RulesetSHA256, coverage.DirectorySHA256 = n, hardeningJournalDigest(full), hardeningJournalDigest(directory)
					if generation(t, socket) != n {
						return coverage, snapshot, errors.New("private observation crossed generation")
					}
					return coverage, snapshot, nil
				}
			}
			firstErr := c.recoverStartupLoadedTargetCleanup(ctx, native, model, ledger, records, observer(c, phase != "known"))
			put(t, caseRoot, "first-result.json", map[string]any{"error": fmt.Sprint(firstErr), "phase": phase})
			if (firstErr == nil) != (phase == "known") {
				t.Fatal(firstErr)
			}
			intent, err := native.ReadFile(intrusionStartupProtectionCleanupIntentLeaf)
			if err != nil {
				t.Fatal(err)
			}
			follow := connect(t)
			after := generation(t, follow)
			want := created + 1
			if phase == "saved-before-delete" {
				want = created
			}
			if after != want {
				t.Fatal("unexpected native deletion count", created, after)
			}
			beforeRead := intrusionUpgradeInventory(t, filepath.Join(caseDir, "native"))
			followErr := follow.recoverStartupLoadedTargetCleanup(ctx, native, model, ledger, records, observer(follow, false))
			put(t, caseRoot, "follow-result.json", map[string]any{"error": fmt.Sprint(followErr), "phase": phase})
			if (followErr == nil) != (phase != "saved-before-delete") {
				t.Fatal(followErr)
			}
			check := connect(t)
			if generation(t, check) != after || !reflect.DeepEqual(beforeRead, intrusionUpgradeInventory(t, filepath.Join(caseDir, "native"))) {
				t.Fatal("existing original intent changed records or resent delete")
			}
			again, _ := native.ReadFile(intrusionStartupProtectionCleanupIntentLeaf)
			if !bytes.Equal(intent, again) {
				t.Fatal("original intent overwritten")
			}
			_, receiptErr := native.Lstat(intrusionStartupProtectionCleanupReceiptLeaf)
			if phase == "known" && receiptErr != nil || phase != "known" && !os.IsNotExist(receiptErr) {
				t.Fatal("historical ACK invented or missing", receiptErr)
			}
			teardown := after
			if phase == "saved-before-delete" {
				snapshot, err := check.observeStartupProtectionOrigin(ctx, native, model, after)
				if err != nil {
					t.Fatal(err)
				}
				matched, err := verifyIntrusionStartupProtectionOriginReceipt(native, model, create, snapshot)
				if err != nil || !matched {
					t.Fatal(err)
				}
				teardown, err = check.delete(ctx, after, snapshot.Table.Handle)
				if err != nil || teardown != after+1 {
					t.Fatal(teardown, err)
				}
				put(t, caseRoot, "qa-teardown.json", map[string]any{"operation": "explicit-private-QA-only", "generation": teardown, "handle": snapshot.Table.Handle, "product_receipt_not_created": true})
			}
			empty(t)
			result := map[string]any{"phase": phase, "initial_generation": before, "created_generation": created, "after_original_controller": after, "after_readonly_follow": after,
				"after_explicit_qa_teardown": teardown, "original_intent_sha256": hardeningJournalDigest(intent), "create_intent_sha256": hardeningJournalDigest(create),
				"historical_cleanup_receipt_exists": receiptErr == nil, "original_error": fmt.Sprint(firstErr), "follow_error": fmt.Sprint(followErr), "passed": true}
			put(t, caseRoot, "result.json", result)
			results = append(results, result)
		}) {
			t.Fatal("original private native phase failed; no later phase submitted")
		}
	}
	if t.Failed() || len(results) != 3 {
		t.Fatal("original private native scenario failed; no success summary")
	}
	empty(t)
	put(t, q, "result.json", map[string]any{"passed": true, "boot": intrusionM646Boot, "netns": intrusionTargetNetNS(), "host_netns": input.HostNetNS, "program_sha256": program.SHA256,
		"scope": "real private native temporary create/delete and ACKs; constructed loaded-target/runtime proof; NOT actual Fail2ban/Root/timer/API", "scenarios": results})
}

func mustM646JSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
