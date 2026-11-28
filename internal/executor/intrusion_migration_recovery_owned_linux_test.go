//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

// Real service death and cgroup-drain component evidence. The private launch
// and claim below are fixture records sampled from a fixed-profile sleep unit,
// not evidence that the installed migration worker or native handoff ran.
func TestOwnedIntrusionMigrationStoppedUnitRecovery(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M634_KILL") != "debian12-fixed-unit-private-records" {
		t.Skip("owned death/drain component only")
	}
	host, err := os.Hostname()
	boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || host != "lima-panel-candidate-m554-debian12" || bootErr != nil || strings.TrimSpace(string(boot)) != os.Getenv("PANEL_OWNED_M634_BOOT") || os.Geteuid() != 0 {
		t.Fatal("wrong owned QA identity")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	id := core.ID()
	unit := intrusionMigrationWorkerUnit(id)
	load, err := RunInspectionCommand(ctx, "/usr/bin/systemctl", "show", unit, "--property=LoadState", "--value")
	if err != nil || strings.TrimSpace(load) != "not-found" {
		t.Fatal("original unit already exists", err)
	}
	base := "/var/lib/panel-m554-qa/m634-native-v2"
	for _, leaf := range []string{"state", "security"} {
		if err := os.Mkdir(filepath.Join(base, leaf), 0700); err != nil {
			t.Fatal(err)
		}
	}
	s := New(Config{StateDir: filepath.Join(base, "state"), SecurityDir: filepath.Join(base, "security"), SystemRoot: "/", Inspect: RunInspectionCommand, Run: func(context.Context, string, ...string) (string, error) {
		t.Fatal("recovery mutated native services")
		return "", nil
	}})
	root, err := s.intrusionMigrationWorkerRoot(true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	launch := intrusionMigrationLaunch{1, id, intrusionBackendProgram{"/opt/panel/releases/0.1.0-dev.private-fixture/bin/panel-executor", strings.Repeat("b", 64)}, strings.TrimSpace(string(boot)), core.Now()}
	raw, _ := json.Marshal(launch)
	raw = append(raw, '\n')
	if err = intrusionBackendExclusiveWrite(root, id+".json", raw); err != nil {
		t.Fatal(err)
	}
	args := []string{"--unit=" + unit, "--no-block"}
	for _, p := range intrusionMigrationWorkerProperties() {
		args = append(args, "--property="+p)
	}
	args = append(args, "--", "/usr/bin/sleep", "60")
	if out, e := RunCommand(ctx, "/usr/bin/systemd-run", args...); e != nil {
		t.Fatal(out, e)
	}
	// This is one new explicitly owned unit. No retry, restart or reset-failed.
	var props map[string]string
	for {
		out, e := RunInspectionCommand(ctx, "/usr/bin/systemctl", "show", unit, intrusionMigrationWorkerPropertyQuery)
		if e != nil {
			t.Fatal(e)
		}
		props = map[string]string{}
		for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				t.Fatal("bad live properties")
			}
			props[k] = v
		}
		if props["MainPID"] != "0" {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	pid, err := strconv.Atoi(props["MainPID"])
	if err != nil {
		t.Fatal(err)
	}
	if err = validateIntrusionMigrationWorkerProperties(props, id, pid, props["InvocationID"]); err != nil {
		t.Fatal(err)
	}
	claim, _ := intrusionBackendGuardEncode(intrusionMigrationWorkerClaim{id, hardeningJournalDigest(raw), props["InvocationID"], pid, core.Now()})
	if err = intrusionBackendExclusiveWrite(root, id+".started.json", claim); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.observeIntrusionMigrationStopped(ctx, id); err == nil {
		t.Fatal("live unit accepted as drained")
	}
	if out, e := RunCommand(ctx, "/usr/bin/systemctl", "kill", "--kill-whom=all", "--signal=SIGKILL", unit); e != nil {
		t.Fatal(out, e)
	}
	for {
		_, _, err = s.observeIntrusionMigrationStopped(ctx, id)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	recovery := core.ID()
	rctx := context.WithValue(ctx, intrusionJobContextKey{}, recovery)
	if err = s.recoverIntrusionOperation(rctx, map[string]any{"transaction_id": id, "plan_sha256": hardeningJournalDigest(raw)}, func(v string) { t.Log(v) }); err != nil {
		t.Fatal(err)
	}
	result, err := s.intrusionMigrationResultRead(id)
	if err != nil || result.RecoveryJobID != recovery {
		t.Fatal(result, err)
	}
	terminal, _, err := intrusionRejoinRead(root, id+".closed.json", id+".closed.json", 8192)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("actual original unit %s, original PID %d, invocation %s, fixture intent %s, private terminal %s", unit, pid, props["InvocationID"], raw, terminal)
	if err = s.intrusionMigrationLaunchAdmission(); err != nil {
		t.Fatal(err)
	}
}

// Explicit continuation of the failed native-v2 observation. It never starts,
// kills, replays or edits the original unit/launch/claim. The original private
// records are retained and bound to that original failed test executable.
func TestOwnedIntrusionMigrationStoppedUnitContinuation(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M634_CONTINUE") != "same-killed-v2-original-no-replay" {
		t.Skip("owned original continuation only")
	}
	host, e := os.Hostname()
	boot, be := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || host != "lima-panel-candidate-m554-debian12" || be != nil || strings.TrimSpace(string(boot)) != os.Getenv("PANEL_OWNED_M634_BOOT") || os.Geteuid() != 0 {
		t.Fatal("wrong owned QA")
	}
	base := "/var/lib/panel-m554-qa/m634-native-v2"
	old, err := os.ReadFile(filepath.Join(base, "executor.test"))
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(old)) != "7c34067e5cf0f17ed668eae46890e8ef8683ecfd7384b740ca7de5ecdc39a07a" {
		t.Fatal("original failed executable changed", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := RunInspectionCommand(ctx, "/usr/bin/systemctl", "show", "panel-m634-stopped-native-v2.service", "--property=MainPID,Result,ExecMainStatus")
	if err != nil || out != "MainPID=0\nResult=exit-code\nExecMainStatus=1\n" {
		t.Fatal("original failed producer not terminal", out, err)
	}
	s := New(Config{StateDir: filepath.Join(base, "state"), SecurityDir: filepath.Join(base, "security"), SystemRoot: "/", Inspect: RunInspectionCommand, Run: func(context.Context, string, ...string) (string, error) {
		t.Fatal("original continuation dispatched mutation")
		return "", nil
	}})
	id := "d1866033543d9f09a87b5f62e908d998"
	_, launch, err := s.intrusionMigrationLaunchRead(id)
	if err != nil {
		t.Fatal(err)
	}
	root, err := s.intrusionMigrationWorkerRoot(false)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err = root.Lstat(id + ".closed.json"); !os.IsNotExist(err) {
		t.Fatal("continuation already recorded or unknown", err)
	}
	_, workspace, err := s.inspectIntrusionMigrationLaunchWorkspace(ctx, intrusionWorkspaceInspection{})
	if err != nil || workspace.Pending == nil || !workspace.Pending.RecoveryPermitted {
		t.Fatal(workspace, err)
	}
	claim, claimPin, err := intrusionRejoinRead(root, id+".started.json", id+".started.json", 8192)
	if err != nil {
		t.Fatal(err)
	}
	recovery := core.ID()
	rctx := context.WithValue(ctx, intrusionJobContextKey{}, recovery)
	if err = s.recoverIntrusionOperation(rctx, map[string]any{"transaction_id": id, "plan_sha256": hardeningJournalDigest(launch)}, func(v string) { t.Log(v) }); err != nil {
		t.Fatal(err)
	}
	result, err := s.intrusionMigrationResultRead(id)
	if err != nil || result.Format != 2 || result.RecoveryJobID != recovery {
		t.Fatal(result, err)
	}
	terminal, pin, err := intrusionRejoinRead(root, id+".closed.json", id+".closed.json", 8192)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.recoverIntrusionOperation(rctx, map[string]any{"transaction_id": id, "plan_sha256": hardeningJournalDigest(launch)}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	again, after, err := intrusionRejoinRead(root, id+".closed.json", id+".closed.json", 8192)
	if err != nil || string(again) != string(terminal) || after != pin {
		t.Fatal("terminal refreshed", err)
	}
	claimAgain, claimAfter, err := intrusionRejoinRead(root, id+".started.json", id+".started.json", 8192)
	if err != nil || string(claimAgain) != string(claim) || claimAfter != claimPin {
		t.Fatal("claim changed", err)
	}
	if err = s.intrusionMigrationLaunchAdmission(); err != nil {
		t.Fatal(err)
	}
	t.Logf("same original launch %s, original claim %s, explicit recovery %s, immutable terminal %s", launch, claim, recovery, terminal)
}
