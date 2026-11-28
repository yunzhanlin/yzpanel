//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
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

const intrusionM500QA = "/var/lib/panel-m493-qa/m500-native-target-cleanup-v2"

func TestOwnedM500Debian12CleanupProducer(t *testing.T) {
	intrusionOwnedInFlightProducer(t, intrusionM500QA)
}
func intrusionM500NativeCASProbe(t *testing.T, ctx context.Context) map[string]any {
	t.Helper()
	run := func(args ...string) []byte {
		t.Helper()
		out, e := exec.CommandContext(ctx, "/usr/sbin/nft", args...).CombinedOutput()
		if e != nil {
			t.Fatal(args, e, string(out))
		}
		return out
	}
	// This fixed private table is a QA object. No production callback selects it.
	run("create", "table", "inet", "panel_m500_cas")
	ch, e := openIntrusionNftCAS()
	if e != nil {
		t.Fatal(e)
	}
	defer func() { ch.Close() }()
	read := func() ([]byte, uint64) {
		t.Helper()
		b := run("-j", "list", "table", "inet", "panel_m500_cas")
		h, e := intrusionTargetTableHandle(b, intrusionManagedPolicy{Table: "panel_m500_cas"})
		if e != nil {
			t.Fatal(e)
		}
		return b, h
	}
	_, old := read()
	run("delete", "table", "inet", "panel_m500_cas")
	run("create", "table", "inet", "panel_m500_cas")
	before, replacement := read()
	if replacement == old {
		t.Fatal("same handle")
	}
	generation, e := ch.generation(ctx)
	if e != nil {
		t.Fatal(e)
	}
	_, e = ch.delete(ctx, generation, old)
	if !errors.Is(e, unix.ENOENT) {
		t.Fatal("old handle not rejected", e)
	}
	after, _ := read()
	if !bytes.Equal(before, after) {
		t.Fatal("replacement changed")
	}
	ch.Close()
	ch, e = openIntrusionNftCAS()
	if e != nil {
		t.Fatal(e)
	}
	stale, e := ch.generation(ctx)
	if e != nil {
		t.Fatal(e)
	}
	run("add", "counter", "inet", "panel_m500_cas", "administrator_counter")
	before, _ = read()
	_, e = ch.delete(ctx, stale, replacement)
	if !errors.Is(e, unix.ERESTART) {
		t.Fatal("stale generation not rejected", e)
	}
	after, _ = read()
	if !bytes.Equal(before, after) {
		t.Fatal("same-handle administrator edit lost")
	}
	ch.Close()
	ch, e = openIntrusionNftCAS()
	if e != nil {
		t.Fatal(e)
	}
	fresh, e := ch.generation(ctx)
	if e != nil {
		t.Fatal(e)
	}
	committed, e := ch.delete(ctx, fresh, replacement)
	if e != nil || committed != fresh+1 {
		t.Fatal("exact generation delete", committed, e)
	}
	directory := run("-j", "list", "tables")
	if bytes.Contains(directory, []byte("panel_m500_cas")) {
		t.Fatal("probe not deleted")
	}
	return map[string]any{"old_handle_rejected_ENOENT": true, "same_handle_policy_change_rejected_ERESTART": true, "rejected_native_images_unchanged": true, "fresh_generation_one_delete_confirmed": true, "probe_cleanup_absent": true}
}
func TestOwnedM500Debian12AtomicTargetCleanup(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M500_READ") != "private-original-target-cleanup" {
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
	if err != nil || program != filepath.Join(intrusionM500QA, "executor.test") {
		t.Fatal("fixed program", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pid := os.Getenv("PANEL_OWNED_M497_F2B_PID")
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM500QA, "security")})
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
	primitive := intrusionM500NativeCASProbe(t, ctx)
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
	proof := map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw), "cleanup_intent_SHA256": hardeningJournalDigest(originalIntent), "cleanup_receipt_SHA256": hardeningJournalDigest(originalReceipt), "primitive_actual_kernel_probes": primitive, "actual_current_phase_generation_handle_cleanup": true, "actual_TCP_reply_dropped_after_durable_cleanup": true, "POST_count": posts.Load(), "GET_original_bytes_and_metadata_unchanged": true, "repeat_native_not_dispatched": true, "quarantined_native_callbacks_refused": true, "target_absent_after_callbacks": true, "original_ticket_and_legacy_protection_retained": true, "cleanup": outcome, "normal_Core_Root_API": false, "normal_installed_acceptance": false, "full_rollback_or_terminal": false, "full_P0_passed": false}
	data, err := json.MarshalIndent(proof, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(intrusionM500QA)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err = intrusionBackendExclusiveWrite(root, "native-target-cleanup-result.json", append(data, '\n')); err != nil {
		t.Fatal(err)
	}
}
