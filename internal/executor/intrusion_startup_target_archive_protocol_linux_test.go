//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"local/panel/internal/core"
)

// Fresh private source/factory/handoff/model/ACK files with a coherent hash
// graph. Process claims, native acknowledgements and current health are still
// constructed; no host daemon, authentication or kernel action occurs.
func intrusionTargetArchiveProtocolFixture(t *testing.T, metadata ...int) (*intrusionStartupFileControl, *os.Root, func(context.Context) ([]byte, error)) {
	t.Helper()
	c, definition, _, prior, ledger, records := intrusionLoadedTargetSteadyFixture(t, metadata...)
	s, g, guard := c.s, c.g, c.guard
	plan, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Reserve a new private original factory transaction, not another daemon
	// migration or a replay of any existing VM task.
	file := s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName)
	if err = os.WriteFile(file, plan.Observation.FactoryFile.Data, 0644); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	if err = s.transitionIntrusionFactory(ctx, c.lock, g, guard, "", func(context.Context, string, string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	factorySHA, err := s.readIntrusionStartupTargetFactory(g, guard)
	if err != nil {
		t.Fatal(err)
	}
	actualFile, err := s.readIntrusionStartupTargetFile(g)
	if err != nil {
		t.Fatal(err)
	}
	current := prior.Current
	current.Configuration, err = s.readIntrusionConfigurationTree(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	current.Timing.Bans = []string{}
	module, _, _, err := renderIntrusionStartupGate(g, guard, current, prior.Spec)
	if err != nil {
		t.Fatal(err)
	}
	frame := prior.Frame
	frame.ModuleSHA256, frame.Wire = hardeningJournalDigest(module), current.Timing
	model, err := planIntrusionStartupProtection(g, guard, current, prior.Spec, frame.ModuleSHA256, frame)
	if err != nil {
		t.Fatal(err)
	}
	modelRaw, _ := intrusionBackendGuardEncode(model)
	create, err := intrusionStartupProtectionIntent(model, g.Protection.BeforeGeneration, core.ID(), core.Now())
	if err != nil {
		t.Fatal(err)
	}
	createRaw, _ := intrusionBackendGuardEncode(create)
	origin := intrusionStartupProtectionOriginReceipt{1, hardeningJournalDigest(createRaw), 123, create.BeforeGeneration + 1, core.Hash("constructed raw native table"), core.Hash("constructed native shape"), create.At}
	originRaw, _ := intrusionBackendGuardEncode(origin)
	ledger.Scope = intrusionStartupHandoffIdentity(g, guard, hardeningJournalDigest(modelRaw), hardeningJournalDigest(originRaw))
	ledger.Capsule.Scope, ledger.Capsule.CapturedAt, ledger.Capsule.Rows = ledger.Scope, float64(time.Now().UnixNano())/1e9, []intrusionStartupBoundHandoffRow{}
	handoff, _, err := intrusionBackendOpenPrivate(definition, intrusionStartupHandoffDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer handoff.Close()
	write := func(root *os.Root, leaf string, raw []byte) intrusionRejoinPin {
		t.Helper()
		if err := root.WriteFile(leaf, raw, 0600); err != nil {
			t.Fatal(err)
		}
		_, pin, err := intrusionRejoinRead(root, leaf, leaf, intrusionBackendArmBytes)
		if err != nil {
			t.Fatal(err)
		}
		return pin
	}
	compact := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return append(b, '\n')
	}
	capsuleRaw := compact(ledger.Capsule)
	ledger.CapsulePin = write(handoff, "capsule.json", capsuleRaw)
	intent, err := intrusionStartupHandoffIntent(ledger.Scope, capsuleRaw)
	if err != nil {
		t.Fatal(err)
	}
	ledger.IntentPin = write(handoff, "intent.json", intent)
	ledger.Stop = intrusionStartupRestartIntent{ledger.Scope.IssuedBoottime + 1, ledger.CapsulePin.SHA256, 1, ":1.7"}
	ledger.StopPin = write(definition, intrusionStartupStopLeaf, compact(ledger.Stop))
	ledger.Restart = ledger.Stop
	ledger.Restart.ArmedBoottime++
	ledger.RestartPin = write(handoff, intrusionStartupRestartLeaf, compact(ledger.Restart))
	ledger.Claim.CapsuleSHA, ledger.Claim.RestartSHA = ledger.CapsulePin.SHA256, ledger.RestartPin.SHA256
	ledger.ClaimPin = write(handoff, intrusionStartupClaimLeaf, compact(ledger.Claim))
	actual, err := readIntrusionStartupRestartLedger(definition, handoff, ledger.Scope, ledger.CapsulePin.SHA256, ":1.7")
	if err != nil {
		t.Fatal(err)
	}
	ledger = actual
	files, _, err := c.records()
	if err != nil {
		t.Fatal(err)
	}
	initial := intrusionStartupDefinitionIntent{1, "load", hardeningJournalDigest(guard), intrusionStartupDefinitionFilesSHA(files, ledger.CapsulePin.SHA256), ":1.7", "", core.Now()}
	initialRaw, _ := intrusionBackendGuardEncode(initial)
	write(definition, "load.intent.json", initialRaw)
	properties := map[string]string{}
	for k, value := range g.Startup.Properties {
		properties[k] = value
	}
	properties["DropInPaths"] = "/" + intrusionStartupDropIn
	properties["ExecStart"] = intrusionStartupUnstartedCommand("/usr/bin/python3.11", "-I -B /"+intrusionStartupLauncher)
	properties["Restart"] = "no"
	for _, state := range []string{"ack", "observed"} {
		receipt := intrusionStartupDefinitionReceipt{1, hardeningJournalDigest(initialRaw), state, "", core.Now()}
		if state == "observed" {
			receipt.Properties = intrusionStartupPropertiesRaw(properties)
		}
		body, _ := intrusionBackendGuardEncode(receipt)
		write(definition, "load."+state+".json", body)
	}
	target, _, err := intrusionBackendOpenPrivate(definition, intrusionStartupTargetDirectory, false)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	var decision intrusionStartupTargetDecision
	if decodeIntrusionV2JSON(records.Raw[0], &decision) != nil {
		t.Fatal("fixture decision")
	}
	decision.Factory, decision.FactoryRecordsSHA = actualFile, factorySHA
	decisionRaw, _ := intrusionStartupTargetCanonical(decision)
	records.Raw[0], records.Pins[0] = decisionRaw, write(target, intrusionStartupTargetDecisionLeaf, decisionRaw)
	accepted := intrusionStartupTargetAcceptance{1, "accepted", records.Pins[0].SHA256, ledger.ClaimPin.SHA256, ledger.Claim, ledger.Restart.ArmedBoottime + 1, time.Now().UnixNano()}
	acceptedRaw, _ := intrusionStartupTargetCanonical(accepted)
	records.Raw[1], records.Pins[1] = acceptedRaw, write(target, intrusionStartupTargetAcceptedLeaf, acceptedRaw)
	loaded := intrusionStartupTargetLoaded{accepted, records.Pins[1].SHA256, actualFile, decision.RecipeSHA}
	loaded.State, loaded.Boottime, loaded.WallNS = "loaded", accepted.Boottime+1, accepted.WallNS+1
	loadedRaw, _ := intrusionStartupTargetCanonical(loaded)
	records.Raw[2], records.Pins[2] = loadedRaw, write(target, intrusionStartupTargetLoadedLeaf, loadedRaw)
	coverage := intrusionStartupTargetCoverage{Format: 1, State: "current_loaded_target_observed", GuardSHA256: hardeningJournalDigest(guard), ClaimSHA256: ledger.ClaimPin.SHA256,
		DecisionSHA256: records.Pins[0].SHA256, AcceptedSHA256: records.Pins[1].SHA256, LoadedSHA256: records.Pins[2].SHA256, FactorySHA256: factorySHA,
		Generation: create.BeforeGeneration + 2, PID: strconv.FormatUint(uint64(ledger.Claim.PID), 10), Start: strconv.FormatUint(ledger.Claim.Start, 10), ActiveAddresses: []string{},
		RulesetSHA256: core.Hash("constructed current target"), DirectorySHA256: core.Hash("constructed directory")}
	cleanup := intrusionStartupTargetCleanupIntent{3, intrusionStartupTargetCleanupOperation, coverage.GuardSHA256, hardeningJournalDigest(createRaw), ledger.Scope.OriginSHA,
		origin.TableHandle, origin.TargetShapeSHA256, origin.TableRawSHA256, coverage, core.Now()}
	cleanupRaw, _ := intrusionBackendGuardEncode(cleanup)
	receipt := intrusionStartupProtectionCleanupReceipt{1, hardeningJournalDigest(cleanupRaw), "delete_acknowledged_absent", coverage.Generation + 1, core.Hash("constructed exact absence"), cleanup.At}
	receiptRaw, _ := intrusionBackendGuardEncode(receipt)
	record, err := s.intrusionStartupProtectionRoot(g, true)
	if err != nil {
		t.Fatal(err)
	}
	defer record.Close()
	write(record, "model.json", modelRaw)
	native, _, err := intrusionBackendOpenPrivate(record, "native", true)
	if err != nil {
		t.Fatal(err)
	}
	defer native.Close()
	for name, raw := range map[string][]byte{intrusionStartupProtectionIntentLeaf: createRaw, intrusionStartupProtectionOriginLeaf: originRaw, intrusionStartupProtectionCleanupIntentLeaf: cleanupRaw, intrusionStartupProtectionCleanupReceiptLeaf: receiptRaw} {
		write(native, name, raw)
	}
	permanentLoaded := false
	view := func(context.Context) (out intrusionStartupLoadedTargetView, err error) {
		out.Files, err = c.loadedTargetSteadyFileState(definition, native, model, ledger, records)
		if err != nil {
			return out, err
		}
		props := intrusionStartupPropertiesFixture()
		props["MainPID"], props["InvocationID"] = coverage.PID, ledger.Claim.InvocationID
		props["DropInPaths"] = "/" + intrusionStartupDropIn
		props["ExecStart"] = intrusionStartupUnstartedCommand("/usr/bin/python3.11", "-I -B /"+intrusionStartupLauncher)
		props["Restart"], props["NeedDaemonReload"] = "no", "no"
		if out.Files.Position == 2 {
			props["NeedDaemonReload"] = "yes"
		}
		if permanentLoaded {
			props["Restart"], props["NeedDaemonReload"] = "on-failure", "no"
		}
		out.Runtime, err = decodeIntrusionStartupReplacementDefinition(intrusionStartupPropertiesRaw(props), g.Startup, ledger.Claim, out.Files.Position == 2)
		return out, err
	}
	if err = c.finishLoadedTargetSteady(context.Background(), definition, native, model, ledger, records, view, func(context.Context, string) error { permanentLoaded = true; return nil }); err != nil {
		t.Fatal(err)
	}
	v, err := view(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	coverage.Generation++
	factory, err := s.readIntrusionStartupTargetFactoryOriginals(context.Background(), g, guard, ledger, records)
	if err != nil {
		t.Fatal(err)
	}
	health := intrusionStartupLoadedTargetSteadyHealth{coverage: coverage, files: v.Files, factory: factory}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	gate := filepath.Join(s.Config.SecurityDir, intrusionStartupGateDirectory, intrusionBackendOperationName(g), g.Protection.Control)
	if err = os.MkdirAll(gate, 0700); err != nil {
		t.Fatal(err)
	}
	gateRoot, err := os.OpenRoot(gate)
	if err != nil {
		t.Fatal(err)
	}
	defer gateRoot.Close()
	gateWrite := func(name string, v any) []byte {
		raw, err := intrusionBackendGuardEncode(v)
		if err != nil {
			t.Fatal(err)
		}
		write(gateRoot, name, raw)
		return raw
	}
	module, binding, _, err := renderIntrusionStartupGate(g, guard, current, model.Spec)
	if err != nil || hardeningJournalDigest(module) != model.ModuleSHA256 {
		t.Fatal("capture/model source mismatch", err)
	}
	moduleName, _ := intrusionCurrentGateModuleName(model.Spec.Control)
	captureIntent := intrusionStartupGateIntent{3, g.ID, g.Attempt, model.Spec.Control, hardeningJournalDigest(guard), model.Spec, filepath.Join(gate, moduleName), hardeningJournalDigest(module), hardeningJournalDigest(binding), core.Now()}
	captureIntentRaw := gateWrite("current.intent.json", captureIntent)
	gateWrite("lease-spec.json", model.Spec)
	write(gateRoot, moduleName, module)
	write(gateRoot, "binding.json", binding)
	for _, phase := range []string{"stage", "begin"} {
		phaseRaw := gateWrite("current-"+phase+".intent.json", intrusionStartupPhaseIntent{1, model.Spec.Control, hardeningJournalDigest(captureIntentRaw), phase, core.Now()})
		result := intrusionCurrentGateAction
		if phase == "begin" {
			result = "started"
		}
		reply, _ := json.Marshal(map[string]any{"format": 3, "passed": true, "phase": phase, "result": result, "identity": intrusionCurrentIdentity(model.Spec, model.ModuleSHA256)})
		gateWrite("current-"+phase+".result.json", intrusionCurrentPhaseReply{3, model.Spec.Control, hardeningJournalDigest(captureIntentRaw), hardeningJournalDigest(phaseRaw), string(reply), core.Now()})
	}
	static := intrusionCurrentStatic{1, model.Spec.Manager.PID, model.Spec.Manager.Start, model.Spec.Version, []string{intrusionLegacyAction, intrusionCurrentGateAction}, intrusionCurrentIdentity(model.Spec, model.ModuleSHA256), model.Spec.Legacy, map[string]int{"maxretry": current.Settings["max_retry"], "findtime": current.Settings["find_time_minutes"] * 60, "bantime": current.Settings["ban_time_minutes"] * 60, "maxmatches": current.MaxMatches}, current.JournalMatch, current.FilterMetadata}
	gateWrite("snapshot.json", intrusionStartupCapture{1, hardeningJournalDigest(guard), model.ModuleSHA256, model.Frame, model.Current, static, core.Now()})
	if err = s.validateIntrusionStartupProtectedCapture(gateRoot, gate, g, model); err != nil {
		t.Fatal("active original capture rejected", err)
	}
	arm := intrusionBackendArm{1, g.ID, g.Attempt, g.StartedAt, intrusionBackendProgram{"/opt/panel/bin/panel-executor", core.Hash("constructed observer")}, hardeningJournalDigest(guard), g}
	armRaw, _ := intrusionBackendArmEncode(arm)
	witnesses := map[string][]byte{"arm.json": armRaw}
	for name, state := range map[string]string{"fence.json": "fenced", "observation.json": "needs_attention"} {
		witnesses[name], _ = intrusionBackendArmEncode(intrusionBackendObserverRecord{1, g.ID, g.Attempt, arm.GuardSHA256, arm.Program.SHA256, state, g.StartedAt})
	}
	observer, _, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, true)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range witnesses {
		write(observer, name, raw)
	}
	observer.Close()
	return c, root, func(ctx context.Context) ([]byte, error) {
		return intrusionStartupTargetArchiveImage(ctx, root, g, guard, ledger, records, health, witnesses)
	}
}

func TestIntrusionTargetArchiveProtocolAcceptsBoundNativeHandoffAndPermanent(t *testing.T) {
	c, root, capture := intrusionTargetArchiveProtocolFixture(t)
	raw, err := capture(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decodeIntrusionStartupTargetArchiveProtocol(raw); err != nil {
		t.Fatal("coherent historical protocol refused", err)
	}
	archive, _, err := intrusionBackendOpenPrivate(root, intrusionStartupArchiveDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	first, err := publishIntrusionStartupProtocolTargetArchive(context.Background(), archive, c.g, capture)
	if err != nil || !first.pin.Exists {
		t.Fatal(err)
	}
	second, err := publishIntrusionStartupProtocolTargetArchive(context.Background(), archive, c.g, capture)
	if err != nil || first.pin != second.pin {
		t.Fatal("semantic read replay changed original archive", err)
	}
}

func TestIntrusionTargetArchiveProtocolRejectsResealedSemanticConflicts(t *testing.T) {
	c, _, capture := intrusionTargetArchiveProtocolFixture(t)
	raw, err := capture(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"publication-receipt", "initial-load-owner", "capsule-value", "stop-value", "ack-without-body", "create-model", "origin-generation", "cleanup-kind", "delete-ack-state", "permanent-custody", "observed-definition"} {
		t.Run(kind, func(t *testing.T) {
			var a intrusionStartupTargetArchive
			json.Unmarshal(raw, &a)
			prefix := intrusionStartupFileDirectory + "/" + intrusionBackendOperationName(c.g) + "/definition/"
			native := intrusionStartupProtectionDirectory + "/" + intrusionBackendOperationName(c.g) + "/" + c.g.Protection.Control + "/native/"
			reseal := func(label string, body []byte) {
				a.Startup.Files[label] = body
				for i, pin := range a.Startup.Entries {
					if pin.Label == label {
						pin.Size, pin.SHA256 = int64(len(body)), hardeningJournalDigest(body)
						a.Startup.Entries[i] = pin
						pin.Label = filepath.Base(label)
						for j := range a.Custody.Native {
							if a.Custody.Native[j].Label == pin.Label {
								a.Custody.Native[j] = pin
							}
						}
						for j := range a.Permanent {
							if a.Permanent[j].Label == pin.Label {
								a.Permanent[j] = pin
							}
						}
					}
				}
			}
			switch kind {
			case "publication-receipt":
				label := intrusionStartupFileDirectory + "/" + intrusionBackendOperationName(c.g) + "/launcher.receipt.json"
				var x intrusionStartupFileReceipt
				json.Unmarshal(a.Startup.Files[label], &x)
				x.ClaimSHA256 = core.Hash("other original claim")
				body, _ := intrusionBackendGuardEncode(x)
				reseal(label, body)
			case "initial-load-owner":
				var x intrusionStartupDefinitionIntent
				json.Unmarshal(a.Startup.Files[prefix+"load.intent.json"], &x)
				x.Owner = ":1.9"
				body, _ := intrusionBackendGuardEncode(x)
				reseal(prefix+"load.intent.json", body)
			case "capsule-value":
				a.Ledger.Capsule.CapturedAt++
			case "stop-value":
				a.Ledger.Stop.ArmedBoottime++
			case "ack-without-body":
				a.Ledger.Ack.Format = 1
			case "create-model":
				var x intrusionStartupProtectionCreateIntent
				json.Unmarshal(a.Startup.Files[native+intrusionStartupProtectionIntentLeaf], &x)
				x.ModelSHA256 = core.Hash("foreign model")
				b, _ := intrusionBackendGuardEncode(x)
				reseal(native+intrusionStartupProtectionIntentLeaf, b)
			case "origin-generation":
				var x intrusionStartupProtectionOriginReceipt
				json.Unmarshal(a.Startup.Files[native+intrusionStartupProtectionOriginLeaf], &x)
				x.Generation++
				b, _ := intrusionBackendGuardEncode(x)
				reseal(native+intrusionStartupProtectionOriginLeaf, b)
			case "cleanup-kind":
				var x intrusionStartupTargetCleanupIntent
				json.Unmarshal(a.Startup.Files[native+intrusionStartupProtectionCleanupIntentLeaf], &x)
				x.Format = 1
				b, _ := intrusionBackendGuardEncode(x)
				reseal(native+intrusionStartupProtectionCleanupIntentLeaf, b)
			case "delete-ack-state":
				var x intrusionStartupProtectionCleanupReceipt
				json.Unmarshal(a.Startup.Files[native+intrusionStartupProtectionCleanupReceiptLeaf], &x)
				x.State = "observed"
				b, _ := intrusionBackendGuardEncode(x)
				reseal(native+intrusionStartupProtectionCleanupReceiptLeaf, b)
			case "permanent-custody":
				var x intrusionStartupSteadyIntent
				json.Unmarshal(a.Startup.Files[prefix+intrusionStartupSteadyLeaf], &x)
				x.TargetRecordsSHA256 = core.Hash("other custody")
				b, _ := json.Marshal(x)
				reseal(prefix+intrusionStartupSteadyLeaf, append(b, '\n'))
			case "observed-definition":
				var x intrusionStartupDefinitionReceipt
				json.Unmarshal(a.Startup.Files[prefix+intrusionStartupSteadyLoadObservedLeaf], &x)
				x.Properties = "MainPID=1\n"
				b, _ := json.Marshal(x)
				reseal(prefix+intrusionStartupSteadyLoadObservedLeaf, append(b, '\n'))
			}
			encoded, _ := json.Marshal(a)
			encoded = append(encoded, '\n')
			if _, err = intrusionStartupTargetArchiveDecode(encoded); err != nil {
				t.Fatal("negative did not preserve structural bindings", err)
			}
			if _, err = decodeIntrusionStartupTargetArchiveProtocol(encoded); err == nil {
				t.Fatal("resealed semantic conflict admitted", kind)
			}
		})
	}
}

func TestIntrusionTargetArchiveProtocolOpaqueContainerCannotPublish(t *testing.T) {
	c, root, capture := intrusionTargetArchiveFixture(t)
	raw, err := capture(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = intrusionStartupTargetArchiveDecode(raw); err != nil {
		t.Fatal(err)
	}
	if _, err = decodeIntrusionStartupTargetArchiveProtocol(raw); err == nil {
		t.Fatal("representative opaque payload granted protocol admission")
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	if _, err = publishIntrusionStartupProtocolTargetArchive(context.Background(), root, c.g, capture); err == nil {
		t.Fatal("opaque archive published")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("refusal changed source/guard or published a file")
	}
}
