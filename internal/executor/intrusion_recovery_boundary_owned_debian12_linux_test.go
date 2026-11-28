//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const intrusionM498QA = "/var/lib/panel-m493-qa/m498-native-recovery-boundary-v1"

func TestOwnedM498Debian12BoundaryProducer(t *testing.T) {
	intrusionOwnedInFlightProducer(t, intrusionM498QA)
}

func TestOwnedM498Debian12CurrentRecoveryBoundary(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M498_READ") != "private-current-recovery-boundary" {
		t.Skip("fixed private current boundary only")
	}
	if err := intrusionM497Machine(); err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"pid", "mnt", "net"} {
		actual, err := os.Readlink("/proc/self/ns/" + ns)
		old := os.Getenv("PANEL_OWNED_M497_HOST_" + strings.ToUpper(ns))
		if err != nil || old == "" || actual == old {
			t.Fatal("private namespace", ns)
		}
	}
	program, err := os.Executable()
	if err != nil || program != filepath.Join(intrusionM498QA, "executor.test") {
		t.Fatal("fixed private program", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pid := os.Getenv("PANEL_OWNED_M497_F2B_PID")
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM498QA, "security")})
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/systemctl" && strings.Join(args, " ") == "show fail2ban.service --property=MainPID,ActiveState" {
			return "MainPID=" + pid + "\nActiveState=active\n", nil
		}
		return run(ctx, name, args...)
	}
	lock, err := s.intrusionMutationLockContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	g, raw, err := s.intrusionBackendGuardPending()
	if err != nil {
		t.Fatal(err)
	}
	boundary, err := s.readIntrusionBackendRecoveryBoundary(ctx, lock, g, raw)
	if err != nil {
		t.Fatal("actual current recovery boundary", err)
	}
	defer boundary.Close()
	if boundary.Phase.Phase != "staged" || len(boundary.Phase.Live.Timing.Bans) != 2 || len(boundary.Phase.Kernel.TargetBans) != 1 || boundary.Phase.Kernel.TargetBans[0].String() != "127.0.0.3" || boundary.Receipt.State != "needs_attention" {
		t.Fatal("actual phase not partial original")
	}
	path := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "dispatch.lock")
	probe, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	if unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB) == nil {
		t.Fatal("boundary lost original EX")
	}
	proof := map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "guard_SHA256": boundary.GuardSHA256, "arm_SHA256": boundary.ArmSHA256, "fence_SHA256": boundary.FenceSHA256, "observation_SHA256": boundary.ObservationSHA256, "receipt_SHA256": boundary.ReceiptSHA256, "current_bans": boundary.Phase.Live.Timing.Bans, "current_target_bans": boundary.Phase.Kernel.TargetBans, "phase": boundary.Phase.Phase, "old_current_coverage": true, "original_lease_EX_held": true, "read_only": true, "recovery_or_rollback_executed": false, "normal_Core_Root_API": false, "normal_installed_acceptance": false, "full_P0_passed": false}
	data, err := json.MarshalIndent(proof, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(intrusionM498QA)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err = intrusionBackendExclusiveWrite(root, "native-current-boundary-result.json", append(data, '\n')); err != nil {
		t.Fatal(err)
	}
}
