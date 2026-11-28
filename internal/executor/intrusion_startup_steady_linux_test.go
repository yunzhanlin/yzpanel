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

	"local/panel/internal/core"
)

func intrusionStartupSteadyFixture(t *testing.T) (*intrusionStartupFileControl, *os.Root, *os.Root, intrusionStartupProtectionModel, intrusionStartupRestartLedger) {
	t.Helper()
	c, _, g, raw := intrusionStartupFilesFixtureWithFormat(t, true, 3)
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
	record := t.TempDir()
	if err := os.Chmod(record, 0700); err != nil {
		t.Fatal(err)
	}
	native, err := os.OpenRoot(record)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { native.Close() })
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	spec := intrusionCurrentGateSpec{3, g.ID, g.Attempt, g.Protection.Control, hardeningJournalDigest(raw), p.BootID,
		c.s.Config.SecurityDir, g.Startup.Manager, p.Observation.Legacy.Version, p.Observation.Legacy.Recipe, "3456", "1234567",
		intrusionBackendProgram{"/usr/bin/panel-executor", core.Hash("steady fixture worker")}, g.Protection.NetNS, 1, 1 + intrusionCurrentGateLifetimeNS}
	module, _, _, err := renderIntrusionStartupGate(g, raw, p.Observation, spec)
	if err != nil {
		t.Fatal(err)
	}
	moduleSHA := core.Hash(string(module))
	wire := intrusionLiveBanWire{Format: 1, PID: spec.Manager.PID, ProcessStart: spec.Manager.Start, Version: spec.Version, Bans: []string{}}
	frame := intrusionCurrentFrame{Format: 1, ID: g.ID, Attempt: g.Attempt, Control: spec.Control, GuardSHA256: spec.GuardSHA256,
		ModuleSHA256: moduleSHA, Phase: "checked", Deadline: spec.DeadlineBoottimeNS, NetNS: spec.NetNS,
		PID: spec.Manager.PID, Start: spec.Manager.Start, Rows: []intrusionCurrentTicket{}, Wire: wire}
	model, err := planIntrusionStartupProtection(g, raw, p.Observation, spec, moduleSHA, frame)
	if err != nil {
		t.Fatal(err)
	}
	create, err := prepareIntrusionStartupProtectionIntent(native, model, g.Protection.BeforeGeneration)
	if err != nil {
		t.Fatal(err)
	}
	scope := intrusionStartupHandoffIdentity(g, raw, core.Hash("fixture model"), core.Hash("fixture origin"))
	ledger := intrusionStartupRestartLedger{Scope: scope, ClaimPin: intrusionRejoinPin{Exists: true, SHA256: core.Hash("fixture claim")}}
	i := intrusionStartupReplacementCleanupIntent{
		Format: 2, Operation: intrusionStartupReplacementCleanupOperation, GuardSHA256: scope.GuardSHA,
		CreateIntentSHA256: hardeningJournalDigest(create), OriginSHA256: scope.OriginSHA, TableHandle: 6,
		TargetShapeSHA256: core.Hash("fixture shape"), TableRawSHA256: core.Hash("fixture table"), At: core.Now(),
		Coverage: intrusionStartupReplacementKernel{
			ClaimSHA256: ledger.ClaimPin.SHA256, Generation: g.Protection.BeforeGeneration + 2,
			RulesetSHA256: core.Hash("fixture ruleset"), DirectorySHA256: core.Hash("fixture directory"),
			IPv4SHA256: core.Hash("fixture ipv4"), IPv6SHA256: core.Hash("fixture ipv6"), ActiveAddresses: []string{},
		},
	}
	iRaw, err := intrusionBackendGuardEncode(i)
	if err != nil {
		t.Fatal(err)
	}
	receipt := intrusionStartupProtectionCleanupReceipt{1, hardeningJournalDigest(iRaw), "delete_acknowledged_absent",
		i.Coverage.Generation + 1, core.Hash("fixture absence"), i.At}
	rRaw, err := intrusionBackendGuardEncode(receipt)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{intrusionStartupProtectionCleanupIntentLeaf: iRaw, intrusionStartupProtectionCleanupReceiptLeaf: rRaw} {
		if err := intrusionBackendExclusiveWrite(native, name, raw); err != nil {
			t.Fatal(err)
		}
	}
	return c, definition, native, model, ledger
}

func TestIntrusionStartupSteadyPublication(t *testing.T) {
	t.Logf("steady-launcher-SHA256=%s", hardeningJournalDigest(intrusionStartupSteadyImages()[0].Data))
	for _, scenario := range []string{"ordered-resume", "no-cleanup", "third-inode", "dropin-first"} {
		t.Run(scenario, func(t *testing.T) {
			c, definition, native, model, ledger := intrusionStartupSteadyFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			images := intrusionStartupSteadyImages()
			if scenario == "no-cleanup" {
				if err := native.Remove(intrusionStartupProtectionCleanupReceiptLeaf); err != nil {
					t.Fatal(err)
				}
				if err := c.publishSteadyFiles(ctx, definition, native, model, ledger, func(context.Context) error { return nil }); err == nil {
					t.Fatal("published without an acknowledged cleanup")
				}
				return
			}
			calls := 0
			stopped := errors.New("stop between publication steps")
			err := c.publishSteadyFiles(ctx, definition, native, model, ledger, func(context.Context) error {
				calls++
				if scenario == "dropin-first" && calls == 2 || scenario != "dropin-first" && calls == 3 {
					return stopped
				}
				return nil
			})
			if !errors.Is(err, stopped) {
				t.Fatal("expected retained intermediate state", err)
			}
			before, err := definition.ReadFile(intrusionStartupSteadyLeaf)
			if err != nil {
				t.Fatal(err)
			}
			var intent intrusionStartupSteadyIntent
			if !intrusionStartupRestartCanonical(before, &intent) {
				t.Fatal("invalid retained intent")
			}
			launcher, err := c.steadySlot("launcher")
			if err != nil {
				t.Fatal(err)
			}
			defer launcher.Close()
			dropin, err := c.steadySlot("service-dropin")
			if err != nil {
				t.Fatal(err)
			}
			defer dropin.Close()
			slots := [2]*intrusionStartupSteadySlot{launcher, dropin}
			position, err := intrusionStartupSteadyPosition(slots, intent)
			if err != nil || scenario == "dropin-first" && position != 0 || scenario != "dropin-first" && position != 1 {
				t.Fatal("launcher must be first", position, err)
			}
			cleanup, err := intrusionStartupSteadyCleanupPin(native, model, ledger)
			if err != nil {
				t.Fatal(err)
			}
			observed, pin, err := c.steadyFilePosition(definition, ledger, cleanup)
			if err != nil || observed != position || !pin.Exists {
				t.Fatal("observer did not admit the exact partial position", observed, err)
			}
			if scenario == "dropin-first" {
				if err := dropin.exchange(); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "third-inode" {
				path := filepath.Join(launcher.target.Name(), launcher.targetLeaf)
				temp := path + ".foreign"
				if err := os.WriteFile(temp, images[0].Data, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(temp, path); err != nil {
					t.Fatal(err)
				}
			}
			reopened, err := c.s.openIntrusionStartupFileControl(c.lock, c.g, c.guard, false)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			err = reopened.publishSteadyFiles(ctx, definition, native, model, ledger, func(context.Context) error { return nil })
			if scenario != "ordered-resume" {
				if err == nil {
					t.Fatal("accepted foreign inode or order")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			position, err = intrusionStartupSteadyPosition(slots, intent)
			if err != nil || position != 2 {
				t.Fatal("retained original inodes and completed new files expected", position, err)
			}
			observed, finalPin, err := reopened.steadyFilePosition(definition, ledger, cleanup)
			if err != nil || observed != 2 || finalPin != pin {
				t.Fatal("observer did not admit the exact completed position", observed, err)
			}
			if err := reopened.publishSteadyFiles(ctx, definition, native, model, ledger, func(context.Context) error { return nil }); err != nil {
				t.Fatal("complete publication did not remain observable", err)
			}
			after, err := definition.ReadFile(intrusionStartupSteadyLeaf)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("original intent changed", err)
			}
		})
	}
}

func TestIntrusionStartupSteadyFilesWithReadOnlyControl(t *testing.T) {
	c, definition, native, model, ledger := intrusionStartupSteadyFixture(t)
	ctx := context.Background()
	if err := c.publishSteadyFiles(ctx, definition, native, model, ledger, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	cleanup, err := intrusionStartupSteadyCleanupPin(native, model, ledger)
	if err != nil {
		t.Fatal(err)
	}
	c.lock.Close()
	lock, err := c.s.intrusionObservationLock()
	if err != nil || lock == nil {
		t.Fatal("missing fixture observation lock", err)
	}
	defer lock.Close()
	before := intrusionUpgradeInventory(t, c.s.Config.SystemRoot)
	observer, err := c.s.loadIntrusionStartupFileControl(nil, c.g, c.guard, func() (*os.Root, bool, error) {
		return c.s.intrusionStartupFileRoot(c.g, false)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	position, pin, err := observer.steadyFilePosition(definition, ledger, cleanup)
	if err != nil || position != len(intrusionStartupSteadyNames) || !pin.Exists {
		t.Fatal("completed steady files could not be observed under SH", position, err)
	}
	if err := c.s.intrusionJournalRequireLock(lock); err == nil {
		t.Fatal("observation supplied exclusive authority")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SystemRoot)) {
		t.Fatal("steady file observation changed original state")
	}
}
