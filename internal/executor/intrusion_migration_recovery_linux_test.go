//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func intrusionMigrationStoppedFixture(t *testing.T) (*Service, *os.Root, string, string, map[string]string) {
	t.Helper()
	id := core.ID()
	s, root := intrusionMigrationEarlyFixture(t, id)
	_, launch, err := s.intrusionMigrationLaunchRead(id)
	if err != nil {
		t.Fatal(err)
	}
	props := map[string]string{
		"Id": intrusionMigrationWorkerUnit(id), "LoadState": "loaded", "Transient": "yes", "ActiveState": "failed", "SubState": "failed",
		"MainPID": "0", "ControlPID": "0", "ExecMainPID": strconv.Itoa(os.Getpid()), "InvocationID": os.Getenv("INVOCATION_ID"), "ControlGroup": "",
		"Job": "", "Restart": "no", "KillMode": "control-group", "ExecMainStartTimestampMonotonic": "100", "ExecMainExitTimestampMonotonic": "200", "Result": "signal",
	}
	base := s.systemPath("/sys/fs/cgroup")
	if err = os.MkdirAll(filepath.Join(base, "system.slice"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(base, "cgroup.controllers"), []byte("memory cpu\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s.Config.Inspect = func(_ context.Context, name string, args ...string) (string, error) {
		if name != "/usr/bin/systemctl" || !reflect.DeepEqual(args, []string{"show", intrusionMigrationWorkerUnit(id), intrusionMigrationStoppedQuery}) {
			t.Fatalf("unexpected inspection: %s %q", name, args)
		}
		return intrusionMigrationTestProperties(props), nil
	}
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("recovery dispatched a host mutation")
		return "", nil
	}
	return s, root, id, hardeningJournalDigest(launch), props
}

func intrusionMigrationTestProperties(props map[string]string) string {
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, props[k])
	}
	return b.String()
}

func TestIntrusionMigrationInterruptedClaimExplicitRecovery(t *testing.T) {
	s, root, id, digest, _ := intrusionMigrationStoppedFixture(t)
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	_, workspace, err := s.inspectIntrusionMigrationLaunchWorkspace(context.Background(), intrusionWorkspaceInspection{})
	if err != nil || workspace.Pending == nil || !workspace.Pending.RecoveryPermitted || workspace.Pending.SHA256 != digest {
		t.Fatal(workspace, err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("GET mutated evidence")
	}
	recovery := core.ID()
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, recovery)
	if err = s.recoverIntrusionOperation(ctx, map[string]any{"transaction_id": id, "plan_sha256": digest}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	result, err := s.intrusionMigrationResultRead(id)
	if err != nil || result.Format != 2 || result.RecoveryJobID != recovery {
		t.Fatal(result, err)
	}
	receipt, err := s.intrusionJobReceipt(id)
	if err != nil || receipt.State != "previous_backend_recovered" || receipt.PlanSHA256 != digest || receipt.RecoveryJobID != recovery {
		t.Fatal(receipt, err)
	}
	if err = s.intrusionMigrationLaunchAdmission(); err != nil {
		t.Fatal(err)
	}
	raw, pin, err := intrusionRejoinRead(root, id+".closed.json", id+".closed.json", 8192)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.recoverIntrusionOperation(ctx, map[string]any{"transaction_id": id, "plan_sha256": digest}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	again, afterPin, err := intrusionRejoinRead(root, id+".closed.json", id+".closed.json", 8192)
	if err != nil || string(raw) != string(again) || pin != afterPin {
		t.Fatal("original terminal changed", err)
	}
	foreign := context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID())
	if err = s.recoverIntrusionOperation(foreign, map[string]any{"transaction_id": id, "plan_sha256": digest}, func(string) {}); err == nil {
		t.Fatal("reassigned recovery identity")
	}
}

func TestIntrusionMigrationInterruptedRecoveryRejectsUnknownOrLive(t *testing.T) {
	for _, scenario := range []string{"live", "queued", "missing-empty-field", "foreign-invocation", "foreign-pid", "unloaded", "restart", "no-exit", "populated", "unsafe-cgroup", "unclaimed", "partial-plan", "other-boot", "wrong-digest"} {
		t.Run(scenario, func(t *testing.T) {
			s, root, id, digest, props := intrusionMigrationStoppedFixture(t)
			switch scenario {
			case "live":
				props["MainPID"] = props["ExecMainPID"]
			case "queued":
				props["Job"] = "123"
			case "missing-empty-field":
				delete(props, "Job")
				props["ForeignField"] = ""
			case "foreign-invocation":
				props["InvocationID"] = core.ID()
			case "foreign-pid":
				props["ExecMainPID"] = "1"
			case "unloaded":
				props["LoadState"] = "not-found"
			case "restart":
				props["Restart"] = "on-failure"
			case "no-exit":
				props["ExecMainExitTimestampMonotonic"] = "0"
			case "populated", "unsafe-cgroup":
				dir := s.systemPath("/sys/fs/cgroup/system.slice/" + intrusionMigrationWorkerUnit(id))
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if scenario == "populated" {
					if err := os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 1\nfrozen 0\n"), 0600); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Symlink("/dev/null", filepath.Join(dir, "cgroup.events")); err != nil {
					t.Fatal(err)
				}
			case "unclaimed":
				if err := root.Remove(id + ".started.json"); err != nil {
					t.Fatal(err)
				}
			case "partial-plan":
				security, err := s.intrusionJournalRoot()
				if err != nil {
					t.Fatal(err)
				}
				defer security.Close()
				plans, _, err := intrusionBackendOpenPrivate(security, intrusionBackendPlanDirectory, true)
				if err != nil {
					t.Fatal(err)
				}
				defer plans.Close()
				if err = intrusionBackendExclusiveWrite(plans, id+".json", []byte("{")); err != nil {
					t.Fatal(err)
				}
			case "other-boot":
				if err := os.WriteFile(s.systemPath("/proc/sys/kernel/random/boot_id"), []byte("69e4d43e-0b62-45d7-b706-9bd8982607c9\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong-digest":
				digest = strings.Repeat("f", 64)
			}
			ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID())
			if err := s.recoverIntrusionOperation(ctx, map[string]any{"transaction_id": id, "plan_sha256": digest}, func(string) { t.Fatal("unverified recovery progressed") }); err == nil {
				t.Fatal("accepted ambiguous recovery")
			}
			if _, err := root.Stat(id + ".closed.json"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("published ambiguous terminal", err)
			}
		})
	}
}

func TestIntrusionMigrationRecoveryTerminalRejectsAlteredProof(t *testing.T) {
	s, root, id, digest, _ := intrusionMigrationStoppedFixture(t)
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID())
	if err := s.recoverIntrusionOperation(ctx, map[string]any{"transaction_id": id, "plan_sha256": digest}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	result, err := s.intrusionMigrationResultRead(id)
	if err != nil {
		t.Fatal(err)
	}
	result.StoppedUnit["InvocationID"] = core.ID()
	raw, _ := json.Marshal(result)
	if err = root.WriteFile(id+".closed.json", append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.intrusionMigrationResultRead(id); err == nil {
		t.Fatal("accepted altered proof")
	}
	if err = s.intrusionMigrationLaunchAdmission(); err == nil {
		t.Fatal("altered proof allowed mutation")
	}
}
