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
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const intrusionM503QA = "/var/lib/panel-m493-qa/m503-native-detach-parallel-v2"

func TestOwnedM503Debian12Producer(t *testing.T) { intrusionOwnedInFlightProducer(t, intrusionM503QA) }

func TestOwnedM503Debian12ParallelDetachment(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M503_READ") != "private-parallel-detachment" {
		t.Skip("fixed private parallel journey only")
	}
	if e := intrusionM497Machine(); e != nil {
		t.Fatal(e)
	}
	for _, ns := range []string{"pid", "mnt", "net"} {
		actual, e := os.Readlink("/proc/self/ns/" + ns)
		old := os.Getenv("PANEL_OWNED_M497_HOST_" + strings.ToUpper(ns))
		if e != nil || old == "" || actual == old {
			t.Fatal("private namespace", ns)
		}
	}
	program, e := os.Executable()
	if e != nil || program != filepath.Join(intrusionM503QA, "executor.test") {
		t.Fatal("fixed program", e)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM503QA, "security")})
	run := s.Config.Run
	pid := os.Getenv("PANEL_OWNED_M497_F2B_PID")
	var RPCs atomic.Int32
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/systemctl" && strings.Join(args, " ") == "show fail2ban.service --property=MainPID,ActiveState" {
			return "MainPID=" + pid + "\nActiveState=active\n", nil
		}
		if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_detach" {
			RPCs.Add(1)
		}
		return run(ctx, name, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	lock, e := s.intrusionMutationLockContext(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	g, raw, e := s.intrusionBackendGuardPending()
	if e != nil {
		t.Fatal(e)
	}
	cleanup, e := s.cleanupIntrusionTarget(ctx, lock, g, raw)
	if e != nil {
		t.Fatal("actual original cleanup", e)
	}
	root, e := os.OpenRoot(intrusionM503QA)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	write := func(name string, v any) {
		t.Helper()
		b, e := json.MarshalIndent(v, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		if e = intrusionBackendExclusiveWrite(root, name, append(b, '\n')); e != nil {
			t.Fatal(e)
		}
	}
	write("parallel-cleanup-ready.json", map[string]any{"id": g.ID, "attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw)})
	wait := func(name string) {
		t.Helper()
		until := time.NewTimer(30 * time.Second)
		defer until.Stop()
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			if _, e := root.Lstat(name); e == nil {
				return
			} else if !os.IsNotExist(e) {
				t.Fatal(e)
			}
			select {
			case <-until.C:
				t.Fatal("original private handshake deadline", name)
			case <-tick.C:
			}
		}
	}
	wait("parallel-binding-held.json")
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	var posts atomic.Int32
	var outcome intrusionTargetDetachObservation
	var mutationErr error
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			if posts.Add(1) != 1 {
				http.Error(w, "duplicate", 409)
				return
			}
			operation, stop := context.WithTimeout(context.Background(), 30*time.Second)
			outcome, mutationErr = s.detachIntrusionTarget(operation, lock, g, raw)
			outcome.Close()
			stop()
			close(done)
			connection, _, e := w.(http.Hijacker).Hijack()
			if e == nil {
				connection.Close()
			}
			return
		}
		if r.Method == "GET" {
			b, e := os.ReadFile(filepath.Join(base, "target-detach.result.json"))
			if e != nil {
				http.Error(w, "original unavailable", 409)
				return
			}
			w.Write(b)
			return
		}
		http.Error(w, "fixed method", 405)
	}))
	defer server.Close()
	client := &http.Client{Timeout: 30 * time.Second}
	request, _ := http.NewRequest("POST", server.URL, nil)
	response, transportErr := client.Do(request)
	if response != nil {
		response.Body.Close()
	}
	<-done
	if transportErr == nil || mutationErr != nil {
		t.Fatal("actual original TCP outcome", transportErr, mutationErr)
	}
	if posts.Load() != 1 || RPCs.Load() != 1 || outcome.State != "confirmed_current_detached" || outcome.Result == nil || outcome.Result.NativeCalled || outcome.Result.TicketsMutated {
		t.Fatal("actual detached once", outcome.State)
	}
	original, e := os.ReadFile(filepath.Join(base, "target-detach.result.json"))
	if e != nil {
		t.Fatal(e)
	}
	meta, e := os.Stat(filepath.Join(base, "target-detach.result.json"))
	if e != nil {
		t.Fatal(e)
	}
	response, e = client.Get(server.URL)
	if e != nil {
		t.Fatal(e)
	}
	observed, e := io.ReadAll(response.Body)
	response.Body.Close()
	if e != nil || !bytes.Equal(observed, original) {
		t.Fatal("GET did not return original", e)
	}
	ctx2, stop2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop2()
	if _, e = s.detachIntrusionTarget(ctx2, lock, g, raw); e == nil || RPCs.Load() != 1 {
		t.Fatal("lost response replayed", e, RPCs.Load())
	}
	current, e := s.observeIntrusionTargetDetachment(ctx2, lock, g, raw)
	if e != nil {
		t.Fatal("current original observation while old callback held", e)
	}
	if current.State != "confirmed_current_detached" || len(current.Current.Current.Live.Timing.Bans) != 3 {
		current.Close()
		t.Fatal("in-flight current tickets not fully covered", current.State, current.Current.Current.Live.Timing.Bans)
	}
	current.Close()
	write("parallel-detach-observed.json", map[string]any{"id": g.ID, "attempt": g.Attempt, "decision_SHA256": outcome.DecisionSHA256, "result_SHA256": outcome.ResultSHA256, "actual_TCP_reply_dropped": true, "POST_count": posts.Load(), "RPC_count": RPCs.Load(), "current_three_tickets_covered": true})
	wait("parallel-actions-continuity.json")
	after, e := os.ReadFile(filepath.Join(base, "target-detach.result.json"))
	afterMeta, me := os.Stat(filepath.Join(base, "target-detach.result.json"))
	if e != nil || me != nil || !bytes.Equal(after, original) || !intrusionCleanupRecordSame(meta, afterMeta) {
		t.Fatal("original result changed", e, me)
	}
	proof := map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw), "decision_SHA256": outcome.DecisionSHA256, "result_SHA256": outcome.ResultSHA256, "cleanup": cleanup, "actual_parallel_legacy_ban_before_target_callback": true, "full_current_three_tickets_covered": true, "actual_TCP_reply_dropped_after_detachment": true, "POST_count": posts.Load(), "RPC_count": RPCs.Load(), "GET_original_bytes_and_metadata_unchanged": true, "repeat_dispatch_refused": true, "subsequent_real_SSH_journal_ban_parent_verified": true, "native_from_detachment": false, "ticket_mutation": false, "normal_Core_Root_API": false, "normal_installed_acceptance": false, "full_rollback_or_terminal": false, "full_P0_passed": false}
	write("native-detach-parallel-result.json", proof)
}
