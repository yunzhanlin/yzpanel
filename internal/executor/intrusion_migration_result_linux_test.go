//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func intrusionMigrationEarlyFixture(t *testing.T, id string) (*Service, *os.Root) {
	t.Helper()
	s, _, _ := intrusionRuntimeFixture(t)
	root, err := s.intrusionMigrationWorkerRoot(true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	boot := "85bf00d0-f2cb-4233-aa9b-4a0438efec02"
	path := s.systemPath("/proc/sys/kernel/random/boot_id")
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte(boot+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	launch := intrusionMigrationLaunch{1, id, intrusionBackendProgram{"/opt/panel/releases/0.1.0-dev.fixture/bin/panel-executor", strings.Repeat("a", 64)}, boot, core.Now()}
	raw, _ := json.Marshal(launch)
	raw = append(raw, '\n')
	if err = intrusionBackendExclusiveWrite(root, id+".json", raw); err != nil {
		t.Fatal(err)
	}
	invocation := core.ID()
	t.Setenv("INVOCATION_ID", invocation)
	claim, _ := intrusionBackendGuardEncode(intrusionMigrationWorkerClaim{id, hardeningJournalDigest(raw), invocation, os.Getpid(), core.Now()})
	if err = intrusionBackendExclusiveWrite(root, id+".started.json", claim); err != nil {
		t.Fatal(err)
	}
	return s, root
}

func TestIntrusionMigrationBeforePreparationClosesOriginalAndReadIsImmutable(t *testing.T) {
	id := core.ID()
	s, root := intrusionMigrationEarlyFixture(t, id)
	if err := s.intrusionMigrationLaunchAdmission(); err == nil {
		t.Fatal("open launch allowed mutation")
	}
	if err := s.closeIntrusionMigrationBeforePreparation(context.Background(), id, errors.New("fixture prerequisite refused")); err != nil {
		t.Fatal(err)
	}
	first, pin, err := intrusionRejoinRead(root, id+".closed.json", id+".closed.json", 8192)
	if err != nil || !pin.Exists {
		t.Fatal(err)
	}
	result, err := s.intrusionMigrationResultRead(id)
	if err != nil || result.State != intrusionMigrationNotStarted {
		t.Fatal(result, err)
	}
	receipt, err := s.intrusionJobReceipt(id)
	if err != nil || receipt.State != "not_started" || receipt.Action != "backend-migration" || receipt.JobID != id || receipt.PlanSHA256 != result.IntentSHA256 {
		t.Fatal(receipt, err)
	}
	if err = s.intrusionMigrationLaunchAdmission(); err != nil {
		t.Fatal("verified early refusal blocked new work", err)
	}
	if err = s.closeIntrusionMigrationBeforePreparation(context.Background(), id, errors.New("different repeated error")); err != nil {
		t.Fatal(err)
	}
	again, pinAgain, err := intrusionRejoinRead(root, id+".closed.json", id+".closed.json", 8192)
	if err != nil || string(again) != string(first) || pinAgain != pin {
		t.Fatal("terminal refreshed", err)
	}
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	if _, err = s.intrusionMigrationResultRead(id); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("terminal read wrote state")
	}
}

func TestIntrusionMigrationBeforePreparationRejectsForeignWorkerOrPlan(t *testing.T) {
	for _, scenario := range []string{"foreign-invocation", "partial-plan"} {
		t.Run(scenario, func(t *testing.T) {
			id := core.ID()
			s, root := intrusionMigrationEarlyFixture(t, id)
			if scenario == "foreign-invocation" {
				t.Setenv("INVOCATION_ID", core.ID())
			} else {
				// The original plan store is under the security anchor, independently of
				// the helper-launch directory. Partial bytes must never qualify as absent.
				security, err := s.intrusionJournalRoot()
				if err != nil {
					t.Fatal(err)
				}
				plans, _, err := intrusionBackendOpenPrivate(security, intrusionBackendPlanDirectory, true)
				security.Close()
				if err != nil {
					t.Fatal(err)
				}
				if err = intrusionBackendExclusiveWrite(plans, id+".json", []byte("{")); err != nil {
					t.Fatal(err)
				}
				plans.Close()
			}
			if err := s.closeIntrusionMigrationBeforePreparation(context.Background(), id, errors.New("failed")); err == nil {
				t.Fatal("unbound early closure accepted")
			}
			if _, err := root.Stat(id + ".closed.json"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("published contradictory terminal", err)
			}
		})
	}
}
