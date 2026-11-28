//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const intrusionM501ConfirmedQA = "/var/lib/panel-m493-qa/m501-native-cleanup-confirmed-v1"

func TestOwnedM501Debian12ConfirmedProducer(t *testing.T) {
	intrusionOwnedInFlightProducer(t, intrusionM501ConfirmedQA)
}
func TestOwnedM501Debian12ConfirmedObservation(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M501_READ") != "private-confirmed-cleanup-observation" {
		t.Skip("fixed private cleanup only")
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
	if err != nil || program != filepath.Join(intrusionM501ConfirmedQA, "executor.test") {
		t.Fatal("fixed program", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pid := os.Getenv("PANEL_OWNED_M497_F2B_PID")
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM501ConfirmedQA, "security")})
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
	var posts atomic.Int32
	var outcome intrusionTargetCleanupReceipt
	var resultErr error
	completed := make(chan struct{})
	moduleBase := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	intentPath := filepath.Join(moduleBase, "target-cleanup.intent.json")
	receiptPath := filepath.Join(moduleBase, "target-cleanup.receipt.json")
	// QA-only real TCP adapter. Exactly one mutation executes; the completed
	// durable response is deliberately lost. GET reads original bytes only.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			if posts.Add(1) != 1 {
				http.Error(w, "duplicate", 409)
				return
			}
			outcome, resultErr = s.cleanupIntrusionTarget(ctx, lock, g, raw)
			close(completed)
			conn, _, e := w.(http.Hijacker).Hijack()
			if e == nil {
				conn.Close()
			}
			return
		}
		if r.Method == "GET" {
			data, e := os.ReadFile(receiptPath)
			if e != nil {
				http.Error(w, "original unavailable", 409)
				return
			}
			w.Write(data)
			return
		}
		http.Error(w, "fixed method", 405)
	}))
	defer server.Close()
	client := &http.Client{Timeout: 30 * time.Second}
	request, _ := http.NewRequestWithContext(ctx, "POST", server.URL, nil)
	response, transportErr := client.Do(request)
	if response != nil {
		response.Body.Close()
	}
	select {
	case <-completed:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if transportErr == nil || resultErr != nil {
		t.Fatal("original TCP boundary", transportErr, resultErr)
	}
	if posts.Load() != 1 || outcome.State != "target_deleted_legacy_retained" {
		t.Fatal("cleanup not completed", outcome)
	}
	originalIntent, err := os.ReadFile(intentPath)
	if err != nil {
		t.Fatal(err)
	}
	originalReceipt, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	intentMeta, _ := os.Stat(intentPath)
	receiptMeta, _ := os.Stat(receiptPath)
	response, err = client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	observed, e := io.ReadAll(response.Body)
	response.Body.Close()
	if e != nil || !bytes.Equal(observed, originalReceipt) {
		t.Fatal("GET changed original", e)
	}
	if _, err = s.cleanupIntrusionTarget(ctx, lock, g, raw); err == nil || !strings.Contains(err.Error(), "只能观察") {
		t.Fatal("repeated mutation not blocked before native", err)
	}
	for _, method := range []string{"start", "stop"} {
		b, e := exec.CommandContext(ctx, "/usr/bin/fail2ban-client", "set", "sshd", "action", "nftables", method).CombinedOutput()
		if e == nil || !bytes.Contains(b, []byte("original target cleanup quarantined")) {
			t.Fatal("actual native callback not quarantined", method, e, string(b))
		}
	}
	for p, b := range map[string][]byte{intentPath: originalIntent, receiptPath: originalReceipt} {
		now, e := os.ReadFile(p)
		if e != nil || !bytes.Equal(now, b) {
			t.Fatal("original cleanup record changed", e)
		}
	}
	i2, _ := os.Stat(intentPath)
	r2, _ := os.Stat(receiptPath)
	if !os.SameFile(i2, intentMeta) || !os.SameFile(r2, receiptMeta) || i2.Size() != intentMeta.Size() || r2.Size() != receiptMeta.Size() || !i2.ModTime().Equal(intentMeta.ModTime()) || !r2.ModTime().Equal(receiptMeta.ModTime()) || i2.Sys().(*syscall.Stat_t).Ctim != intentMeta.Sys().(*syscall.Stat_t).Ctim || r2.Sys().(*syscall.Stat_t).Ctim != receiptMeta.Sys().(*syscall.Stat_t).Ctim {
		t.Fatal("record metadata changed")
	}
	tables, err := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", "tables").Output()
	if err != nil || bytes.Contains(tables, []byte("f2b-table")) || bytes.Contains(tables, []byte("panel_m500_cas")) {
		t.Fatal("native target recreated", err)
	}
	observeCtx, observeDone := context.WithTimeout(context.Background(), 30*time.Second)
	defer observeDone()
	var observedIntent, observedReceipt string
	for n := 0; n < 2; n++ {
		observation, e := s.observeIntrusionTargetCleanup(observeCtx, lock, g, raw)
		if e != nil {
			t.Fatal("production original observation", e)
		}
		if observation.State != "confirmed_current_target_absent" || !observation.HistoricalCommitConfirmed || !observation.ContinueWithoutDelete || observation.Receipt == nil || observation.ReceiptState != "confirmed" {
			observation.Close()
			t.Fatal("confirmed observation changed", observation.State)
		}
		if n == 0 {
			observedIntent = observation.IntentSHA256
			observedReceipt = observation.ReceiptSHA256
		} else if observedIntent != observation.IntentSHA256 || observedReceipt != observation.ReceiptSHA256 {
			observation.Close()
			t.Fatal("repeat read changed originals")
		}
		observation.Close()
	}
	afterIntent, _ := os.ReadFile(intentPath)
	afterReceipt, _ := os.ReadFile(receiptPath)
	oi, _ := os.Stat(intentPath)
	orr, _ := os.Stat(receiptPath)
	if !intrusionCleanupRecordSame(intentMeta, oi) || !intrusionCleanupRecordSame(receiptMeta, orr) {
		t.Fatal("original metadata changed during observer")
	}
	if !bytes.Equal(afterIntent, originalIntent) || !bytes.Equal(afterReceipt, originalReceipt) {
		t.Fatal("observation rewrote records")
	}
	proof := map[string]any{"production_observer_twice": true, "observation_state": "confirmed_current_target_absent", "history_confirmed": true, "continue_without_delete": true, "original_observation_bytes_unchanged": true, "original_observation_bytes_inodes_times_unchanged": true, "passed": true, "job": g.ID, "attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw), "cleanup_intent_SHA256": hardeningJournalDigest(originalIntent), "cleanup_receipt_SHA256": hardeningJournalDigest(originalReceipt), "actual_current_phase_generation_handle_cleanup": true, "actual_TCP_reply_dropped_after_durable_cleanup": true, "POST_count": posts.Load(), "GET_original_bytes_and_metadata_unchanged": true, "repeat_native_not_dispatched": true, "quarantined_native_callbacks_refused": true, "target_absent_after_callbacks": true, "original_ticket_and_legacy_protection_retained": true, "cleanup": outcome, "normal_Core_Root_API": false, "normal_installed_acceptance": false, "full_rollback_or_terminal": false, "full_P0_passed": false}
	data, err := json.MarshalIndent(proof, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(intrusionM501ConfirmedQA)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err = intrusionBackendExclusiveWrite(root, "native-cleanup-observation-result.json", append(data, '\n')); err != nil {
		t.Fatal(err)
	}
}
