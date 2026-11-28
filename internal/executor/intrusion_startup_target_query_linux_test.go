//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"local/panel/internal/core"
)

// Real private original file, factory, definition and handoff ledgers; fake
// process claim/target acceptance. No real service or native policy changes.
func intrusionFirstLoadedFixture(t *testing.T) (*intrusionStartupFileControl, *os.Root, *os.Root, *os.Root, intrusionStartupRestartLedger, intrusionStartupTargetLoaded) {
	t.Helper()
	c, s, lock, g, guard, definition := intrusionTargetDecisionControlFixture(t, true)
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	if err := s.prepareIntrusionStartupTargetDecision(ctx, lock, g, guard, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	target, _, err := s.intrusionStartupTargetRoot(g, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { target.Close() })
	handoff, _, err := intrusionBackendOpenPrivate(definition, intrusionStartupHandoffDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { handoff.Close() })
	scope := intrusionStartupHandoffIdentity(g, guard, core.Hash("constructed original model"), core.Hash("constructed original origin"))
	capsule := intrusionStartupHandoffCapsule{Format: 1, Scope: scope, CapturedAt: float64(time.Now().Unix()), Rows: []intrusionStartupBoundHandoffRow{}}
	capsuleRaw, err := writeIntrusionStartupRestartRecord(handoff, "capsule.json", capsule)
	if err != nil {
		t.Fatal(err)
	}
	capsuleSHA := hardeningJournalDigest(capsuleRaw)
	intentRaw, err := intrusionStartupHandoffIntent(scope, capsuleRaw)
	if err != nil || intrusionBackendExclusiveWrite(handoff, "intent.json", intentRaw) != nil {
		t.Fatal("construct original handoff intent", err)
	}
	files, _, err := c.records()
	if err != nil {
		t.Fatal(err)
	}
	owner := ":1.7"
	load := intrusionStartupDefinitionIntent{1, "load", hardeningJournalDigest(guard), intrusionStartupDefinitionFilesSHA(files, capsuleSHA), owner, "", core.Now()}
	loadRaw, err := intrusionStartupWriteDefinition(definition, "load.intent.json", load)
	if err != nil {
		t.Fatal(err)
	}
	properties := map[string]string{}
	for k, v := range g.Startup.Properties {
		properties[k] = v
	}
	properties["DropInPaths"] = "/" + intrusionStartupDropIn
	properties["ExecStart"] = intrusionStartupUnstartedCommand("/usr/bin/python3.11", "-I -B /"+intrusionStartupLauncher)
	properties["Restart"] = "no"
	for _, state := range []string{"ack", "observed"} {
		r := intrusionStartupDefinitionReceipt{1, hardeningJournalDigest(loadRaw), state, "", core.Now()}
		if state == "observed" {
			r.Properties = intrusionStartupPropertiesRaw(properties)
		}
		if _, err = intrusionStartupWriteDefinition(definition, "load."+state+".json", r); err != nil {
			t.Fatal(err)
		}
	}
	stop := intrusionStartupRestartIntent{scope.IssuedBoottime + 1, capsuleSHA, 1, owner}
	if _, err = writeIntrusionStartupRestartRecord(definition, intrusionStartupStopLeaf, stop); err != nil {
		t.Fatal(err)
	}
	restart := stop
	restart.ArmedBoottime++
	restartRaw, err := writeIntrusionStartupRestartRecord(handoff, intrusionStartupRestartLeaf, restart)
	if err != nil {
		t.Fatal(err)
	}
	claim := intrusionStartupRestartClaim{BootID: scope.BootID, CapsuleSHA: capsuleSHA, Format: 1, InvocationID: core.ID(), NetNS: scope.NetNS,
		PID: scope.OldPID + 1, RestartSHA: hardeningJournalDigest(restartRaw), Start: scope.OldStart + 1}
	if _, err = writeIntrusionStartupRestartRecord(handoff, intrusionStartupClaimLeaf, claim); err != nil {
		t.Fatal(err)
	}
	ledger, err := readIntrusionStartupRestartLedger(definition, handoff, scope, capsuleSHA, owner)
	if err != nil {
		t.Fatal(err)
	}
	var decision intrusionStartupTargetDecision
	_, dp, err := readIntrusionStartupTargetRecord(target, intrusionStartupTargetDecisionLeaf, &decision)
	if err != nil {
		t.Fatal(err)
	}
	when := decision.CreatedBoottime
	if when < restart.ArmedBoottime {
		when = restart.ArmedBoottime
	}
	accepted := intrusionStartupTargetAcceptance{1, "accepted", dp.SHA256, ledger.ClaimPin.SHA256, claim, when + 1, time.Now().UnixNano()}
	acceptedRaw, err := intrusionStartupTargetCanonical(accepted)
	if err != nil || target.WriteFile(intrusionStartupTargetAcceptedLeaf, acceptedRaw, 0600) != nil {
		t.Fatal("construct original acceptance", err)
	}
	loaded := intrusionStartupTargetLoaded{accepted, hardeningJournalDigest(acceptedRaw), decision.Factory, decision.RecipeSHA}
	loaded.State, loaded.Boottime, loaded.WallNS = "loaded", accepted.Boottime+1, accepted.WallNS+1
	return c, definition, handoff, target, ledger, loaded
}

func TestIntrusionFirstLoadedQueryBreaksReadDependencyWithoutMutationGrant(t *testing.T) {
	for _, scenario := range []string{"known", "already-present", "lost-written", "lost-unwritten"} {
		t.Run(scenario, func(t *testing.T) {
			c, definition, handoff, target, ledger, loaded := intrusionFirstLoadedFixture(t)
			body, _ := intrusionStartupTargetCanonical(loaded)
			if scenario == "already-present" {
				if err := target.WriteFile(intrusionStartupTargetLoadedLeaf, body, 0600); err != nil {
					t.Fatal(err)
				}
			} else if _, err := c.readStartupReplacementLedger(definition, handoff); err == nil {
				t.Fatal("ordinary ledger reader treated acceptance as fully loaded")
			}
			q, err := c.readStartupTargetQueryLedger(definition, handoff)
			if err != nil || !reflect.DeepEqual(q.ledger, ledger) || q.state.Loaded.Exists != (scenario == "already-present") {
				t.Fatal("cannot read original accepted prefix", err)
			}
			before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
			calls := 0
			c.s.Config.Run = func(context.Context, string, ...string) (string, error) {
				t.Fatal("query prefix issued service/action command")
				return "", nil
			}
			c.s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
				calls++
				if name != "/usr/bin/fail2ban-client" || len(args) != 6 || args[0] != "get" || args[1] != "sshd" || args[2] != "panel-target-loaded" ||
					args[3] != ledger.ClaimPin.SHA256 || args[4] != q.state.Decision.SHA256 || !core.ValidID(args[5]) {
					t.Fatal("not one fixed original target GET", name, args)
				}
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 4*time.Second {
					t.Fatal("unbounded GET")
				}
				if scenario != "lost-unwritten" {
					if err := target.WriteFile(intrusionStartupTargetLoadedLeaf, body, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if scenario == "lost-written" || scenario == "lost-unwritten" {
					return "", errors.New("constructed unknown GET reply")
				}
				out, err := json.Marshal(map[string]any{"format": 1, "nonce": args[5], "claim_sha256": args[3], "decision_sha256": args[4], "accepted_sha256": loaded.AcceptedSHA, "loaded_sha256": hardeningJournalDigest(body)})
				return string(out), err
			}
			records, err := c.confirmStartupTargetLoaded(context.Background(), definition, handoff, q)
			ok := scenario == "known" || scenario == "already-present"
			if (err == nil) != ok || calls != map[bool]int{true: 0, false: 1}[scenario == "already-present"] {
				t.Fatal("wrong first GET outcome", calls, err)
			}
			if scenario == "lost-unwritten" {
				if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
					t.Fatal("lost unwritten reply manufactured evidence")
				}
				return
			}
			if scenario == "lost-written" {
				// A later explicit read observes the original server receipt; it
				// must not issue another GET or convert the first failure to success.
				records, err = c.confirmStartupTargetLoaded(context.Background(), definition, handoff, q)
				if err != nil || calls != 1 {
					t.Fatal("explicit read replayed GET", calls, err)
				}
			}
			if !bytes.Equal(records.Raw[2], body) {
				t.Fatal("not same original loaded bytes")
			}
			full, err := c.readStartupReplacementLedger(definition, handoff)
			if err != nil || !reflect.DeepEqual(full, ledger) {
				t.Fatal("full ordinary ledger did not retain original claim", err)
			}
			snapshot := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
			count := calls
			if _, err = c.confirmStartupTargetLoaded(context.Background(), definition, handoff, q); err != nil || calls != count || !reflect.DeepEqual(snapshot, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
				t.Fatal("repeated read changed evidence or repeated GET", err)
			}
		})
	}
}

func TestIntrusionFirstLoadedQueryRejectsUnknownOrChangedPrefix(t *testing.T) {
	for _, kind := range []string{"missing-acceptance", "partial-loaded", "unsafe-loaded", "orphan-steady", "other-claim", "accepted-new-inode", "changed-factory", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			c, definition, handoff, target, _, _ := intrusionFirstLoadedFixture(t)
			q, err := c.readStartupTargetQueryLedger(definition, handoff)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			switch kind {
			case "missing-acceptance":
				err = target.Remove(intrusionStartupTargetAcceptedLeaf)
			case "partial-loaded":
				err = target.WriteFile(intrusionStartupTargetLoadedLeaf, []byte("{"), 0600)
			case "unsafe-loaded":
				err = target.Symlink("/dev/null", intrusionStartupTargetLoadedLeaf)
			case "orphan-steady":
				err = definition.WriteFile(intrusionStartupSteadyLeaf, []byte("{}\n"), 0600)
			case "other-claim":
				q.ledger.Claim.PID++
			case "accepted-new-inode":
				body, e := target.ReadFile(intrusionStartupTargetAcceptedLeaf)
				if e != nil {
					t.Fatal(e)
				}
				if err = target.WriteFile("replacement", body, 0600); err == nil {
					err = target.Rename("replacement", intrusionStartupTargetAcceptedLeaf)
				}
			case "changed-factory":
				p := c.s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName)
				err = os.WriteFile(p, []byte("# private administrator change\n"), 0644)
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			c.s.Config.Run = func(context.Context, string, ...string) (string, error) {
				t.Fatal("unsafe prefix dispatched")
				return "", nil
			}
			c.s.Config.Inspect = c.s.Config.Run
			before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
			if _, err = c.confirmStartupTargetLoaded(ctx, definition, handoff, q); err == nil {
				t.Fatal("unsafe prefix admitted GET")
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
				t.Fatal("unsafe prefix repaired original records")
			}
		})
	}
}
