//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const intrusionM501PartialQA = "/var/lib/panel-m493-qa/m501-native-cleanup-partial-v1"

func TestOwnedM501Debian12PartialProducer(t *testing.T) {
	intrusionOwnedInFlightProducer(t, intrusionM501PartialQA)
}
func intrusionM501PartialService(t *testing.T, flag, expected string) (*Service, context.Context, *os.File, intrusionBackendGuard, []byte, func()) {
	t.Helper()
	if os.Getenv(flag) != expected {
		t.Skip("fixed private partial worker/observer")
	}
	if e := intrusionM497Machine(); e != nil {
		t.Fatal(e)
	}
	for _, ns := range []string{"pid", "mnt", "net"} {
		current, e := os.Readlink("/proc/self/ns/" + ns)
		old := os.Getenv("PANEL_OWNED_M497_HOST_" + strings.ToUpper(ns))
		if e != nil || old == "" || current == old {
			t.Fatal("private namespace", ns)
		}
	}
	p, e := os.Executable()
	if e != nil || p != filepath.Join(intrusionM501PartialQA, "executor.test") {
		t.Fatal("fixed partial program")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM501PartialQA, "security")})
	run := s.Config.Run
	pid := os.Getenv("PANEL_OWNED_M497_F2B_PID")
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/systemctl" && strings.Join(args, " ") == "show fail2ban.service --property=MainPID,ActiveState" {
			return "MainPID=" + pid + "\nActiveState=active\n", nil
		}
		return run(ctx, name, args...)
	}
	lock, e := s.intrusionMutationLockContext(ctx)
	if e != nil {
		cancel()
		t.Fatal(e)
	}
	g, raw, e := s.intrusionBackendGuardPending()
	if e != nil {
		lock.Close()
		cancel()
		t.Fatal(e)
	}
	return s, ctx, lock, g, raw, func() { lock.Close(); cancel() }
}
func TestOwnedM501Debian12PartialCleanupWorker(t *testing.T) {
	s, ctx, lock, g, raw, close := intrusionM501PartialService(t, "PANEL_OWNED_M501_WORKER", "private-partial-cleanup-worker")
	defer close()
	out, e := s.cleanupIntrusionTarget(ctx, lock, g, raw)
	t.Fatal("original cleanup worker survived fixed private receipt-open SIGKILL boundary", out, e)
}
func TestOwnedM501Debian12PartialObservation(t *testing.T) {
	s, ctx, lock, g, raw, close := intrusionM501PartialService(t, "PANEL_OWNED_M501_PARTIAL_READ", "private-partial-cleanup-observation")
	defer close()
	module := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	receiptPath := filepath.Join(module, "target-cleanup.receipt.json")
	intentPath := filepath.Join(module, "target-cleanup.intent.json")
	r, e := os.ReadFile(receiptPath)
	if e != nil || len(r) != 0 {
		t.Fatal("actual killed receipt not empty", e)
	}
	intent, e := os.ReadFile(intentPath)
	if e != nil {
		t.Fatal(e)
	}
	rmeta, _ := os.Stat(receiptPath)
	imeta, _ := os.Stat(intentPath)
	var intentSHA, receiptSHA string
	for n := 0; n < 2; n++ {
		o, e := s.observeIntrusionTargetCleanup(ctx, lock, g, raw)
		if e != nil {
			t.Fatal("production unknown-outcome observation", e)
		}
		if o.State != "unconfirmed_current_target_absent" || o.ReceiptState != "partial_unknown" || o.HistoricalCommitConfirmed || o.Receipt != nil || !o.ContinueWithoutDelete || o.ContinuationBasis != "current_absence_and_legacy_coverage_not_commit_history" || o.Current.Kernel.TargetPresent {
			o.Close()
			t.Fatal("partial promoted to historical success", o.State, o.ReceiptState)
		}
		if n == 0 {
			intentSHA = o.IntentSHA256
			receiptSHA = o.ReceiptSHA256
		} else if intentSHA != o.IntentSHA256 || receiptSHA != o.ReceiptSHA256 {
			o.Close()
			t.Fatal("same attempt read changed evidence")
		}
		o.Close()
	}
	rn, _ := os.ReadFile(receiptPath)
	in, _ := os.ReadFile(intentPath)
	rnow, _ := os.Stat(receiptPath)
	inow, _ := os.Stat(intentPath)
	if !bytes.Equal(r, rn) || !bytes.Equal(intent, in) || !os.SameFile(rnow, rmeta) || !os.SameFile(inow, imeta) || rnow.Sys().(*syscall.Stat_t).Ctim != rmeta.Sys().(*syscall.Stat_t).Ctim || inow.Sys().(*syscall.Stat_t).Ctim != imeta.Sys().(*syscall.Stat_t).Ctim || !rnow.ModTime().Equal(rmeta.ModTime()) || !inow.ModTime().Equal(imeta.ModTime()) {
		t.Fatal("partial evidence rewritten")
	}
	proof := map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw), "cleanup_intent_SHA256": intentSHA, "cleanup_receipt_SHA256": receiptSHA, "receipt_bytes": len(r), "production_observer_twice": true, "observation_state": "unconfirmed_current_target_absent", "receipt_state": "partial_unknown", "history_confirmed": false, "continue_without_delete": true, "continuation_basis": "current_absence_and_legacy_coverage_not_commit_history", "original_observation_bytes_inodes_times_unchanged": true, "no_new_delete_or_result_write": true, "normal_Core_Root_API": false, "normal_installed_acceptance": false, "full_rollback_or_terminal": false, "full_P0_passed": false}
	data, e := json.MarshalIndent(proof, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(intrusionM501PartialQA)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	if e = intrusionBackendExclusiveWrite(root, "native-cleanup-observation-result.json", append(data, '\n')); e != nil {
		t.Fatal(e)
	}
}
