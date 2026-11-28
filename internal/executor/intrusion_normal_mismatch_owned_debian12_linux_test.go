//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"local/panel/internal/core"
)

const intrusionM512ReadOnlyQA = "/var/lib/panel-m511-qa/m512-current-readonly-v1"

func TestOwnedM512NormalExpiredCurrentRefusesUnprovenRemoval(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M512_READONLY") != "normal-expired-current-guard" {
		t.Skip("fixed owned normal read-only mismatch proof")
	}
	host, e := os.Hostname()
	boot, b := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, x := os.Executable()
	if e != nil || b != nil || x != nil || host != "lima-panel-managed-m511-debian12" || string(boot) != intrusionM511ManagerBoot+"\n" || exe != filepath.Join(intrusionM512ReadOnlyQA, "executor.test") || os.Geteuid() != 0 {
		t.Fatal("fixed normal host and read-only program")
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM512QA, "security")})
	ctx := context.Background()
	lock, e := s.intrusionMutationLockContext(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	g, raw, e := s.intrusionBackendGuardPending()
	if e != nil {
		t.Fatal(e)
	}
	before := intrusionCleanupObservationFiles(t, s)
	current, e := s.observeIntrusionBackend(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if len(current.Timing.Bans) != 0 {
		t.Fatal("current natural expiry not complete")
	}
	manager, e := s.readIntrusionRejoinManager(ctx, current)
	if e != nil {
		t.Fatal(e)
	}
	k, e := s.readIntrusionBackendKernelSample(ctx, "f2b-table")
	if e != nil {
		t.Fatal(e)
	}
	_, _, modelErr := intrusionRejoinModel(intrusionRejoinImageOf(k), current, "f2b-table")
	if modelErr == nil {
		t.Fatal("unexpectedly admitted untracked original rejects")
	}
	channel, e := openIntrusionNftCAS()
	if e != nil {
		t.Fatal(e)
	}
	defer channel.Close()
	generation, e := channel.generation(ctx)
	if e != nil {
		t.Fatal(e)
	}
	status, operationErr := s.repairIntrusionLegacyRejoined(ctx, lock, g, raw, core.ID())
	if operationErr == nil || status.MutationSentThisCall || status.OriginalGuardReleased || status.GlobalTerminalWritten {
		t.Fatal("mismatch became mutation or completion", operationErr, status.State)
	}
	afterGeneration, e := channel.generation(ctx)
	if e != nil || afterGeneration != generation {
		t.Fatal("kernel changed during read-only refusal", e)
	}
	after := intrusionCleanupObservationFiles(t, s)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("refusal changed old pending/history")
	}
	if _, e = os.Lstat(filepath.Join(s.Config.SecurityDir, intrusionRejoinDirectory)); !os.IsNotExist(e) {
		t.Fatal("failed current admission wrote controls", e)
	}
	root, e := os.OpenRoot(intrusionM512ReadOnlyQA)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	result := map[string]any{"passed": true, "original_job": g.ID, "original_attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw), "actual_current": current, "actual_current_kernel": k, "actual_normal_manager": manager, "pure_current_model_error": modelErr.Error(), "normal_default_repair_error": operationErr.Error(), "native_generation_before": generation, "native_generation_after": afterGeneration, "old_security_history_unchanged": true, "no_new_control_namespace": true, "no_native_mutation_or_completion": true, "original_guard_raw": json.RawMessage(raw), "normal_Core_API": false, "full_recovery_passed": false, "full_P0_passed": false}
	data, e := json.MarshalIndent(result, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = intrusionBackendExclusiveWrite(root, "refusal-result.json", append(data, '\n')); e != nil {
		t.Fatal(e)
	}
}
