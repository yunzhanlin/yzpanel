//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"local/panel/internal/core"
)

const intrusionM517QA = "/var/lib/panel-m511-qa/m517-normal-terminal-v1"

func intrusionM517Service(t *testing.T) *Service {
	t.Helper()
	if os.Getenv("PANEL_OWNED_M517_TERMINAL") != "debian12-normal-backend-recovery-terminal" {
		t.Skip("fixed normal recovery terminal qualification")
	}
	host, e := os.Hostname()
	boot, b := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, x := os.Executable()
	if e != nil || b != nil || x != nil || os.Geteuid() != 0 || host != "lima-panel-managed-m511-debian12" || string(boot) != intrusionM511ManagerBoot+"\n" || exe != filepath.Join(intrusionM517QA, "executor.test") || intrusionTargetNetNS() != 4026531840 {
		t.Fatal("fixed original host/program/boot/network identity")
	}
	for _, dir := range []string{"state", "conf", "sites"} {
		path := filepath.Join(intrusionM517QA, dir)
		if e = os.MkdirAll(path, 0700); e != nil {
			t.Fatal(e)
		}
	}
	return New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM512QA, "security"), StateDir: filepath.Join(intrusionM517QA, "state"), ConfDir: filepath.Join(intrusionM517QA, "conf"), SitesDir: filepath.Join(intrusionM517QA, "sites")})
}

func intrusionM517RootWorker(t *testing.T, s *Service, store *core.Store, dropFirst bool) (context.CancelFunc, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("unix", filepath.Join(intrusionM517QA, "root.sock"))
	if err != nil {
		t.Fatal(err)
	}
	calls := &atomic.Int32{}
	inner := s.Handler()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/software/intrusion-prevention/recover" {
			http.Error(w, "private QA accepts only the normal recovery route", 404)
			return
		}
		n := calls.Add(1)
		if dropFirst && n == 1 {
			recorder := httptest.NewRecorder()
			inner.ServeHTTP(recorder, r)
			intrusionM507Save(t, intrusionM517QA, "committed-response-before-drop.json", map[string]any{"status": recorder.Code, "body": recorder.Body.String(), "actual_normal_handler": true})
			connection, _, e := w.(http.Hijacker).Hijack()
			if e == nil {
				connection.Close()
			}
			return
		}
		inner.ServeHTTP(w, r)
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go server.Serve(listener)
	ctx, cancel := context.WithCancel(context.Background())
	go core.RunWorker(ctx, store, core.NewExecutorClient(filepath.Join(intrusionM517QA, "root.sock")))
	return func() { cancel(); server.Close(); listener.Close() }, calls
}

func TestOwnedM517NormalBackendTerminalPublicationCutProducer(t *testing.T) {
	s := intrusionM517Service(t)
	g, guard, err := s.intrusionBackendGuardPending()
	if err != nil || hardeningJournalDigest(guard) != "151f91869c7d0a062b30c3fe7c235127a040364fbdd38ba0d1d9adea9376d3c8" {
		t.Fatal("original guard", err)
	}
	current, err := s.observeIntrusionBackend(context.Background())
	if err != nil || len(current.Timing.Bans) != 1 || !strings.HasPrefix(current.Timing.Bans[0], "127.0.0.13 \t") {
		t.Fatal("genuine current SSH ban precondition", err)
	}
	if _, _, err = s.intrusionBackendTerminalRead(g.ID); !os.IsNotExist(err) {
		t.Fatal("terminal already exists", err)
	}
	store, err := core.OpenStore(filepath.Join(intrusionM517QA, "core.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	settings := map[string]any{"transaction_id": g.ID, "plan_sha256": hardeningJournalDigest(guard), "confirm": g.ID}
	id, err := store.QueueSoftwareAction("intrusion-prevention", "recover", settings, "m517-real-original-guard-recovery", "owned-QA")
	if err != nil {
		t.Fatal(err)
	}
	again, err := store.QueueSoftwareAction("intrusion-prevention", "recover", settings, "m517-real-original-guard-recovery", "owned-QA")
	if err != nil || again != id {
		t.Fatal("original recovery idempotency", err)
	}
	program, err := intrusionBackendProgramRead(filepath.Join(intrusionM517QA, "executor.test"), false)
	if err != nil {
		t.Fatal(err)
	}
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Fields(string(stat)[strings.LastIndex(string(stat), ") ")+2:])[19]
	intrusionM507Save(t, intrusionM517QA, "terminal-cut-ready.json", map[string]any{"ID": g.ID, "Attempt": g.Attempt, "Control": id, "GuardSHA256": hardeningJournalDigest(guard), "ProgramSHA256": program.SHA256, "PID": os.Getpid(), "Start": start, "real_Core_queue_not_original_job_fabrication": true})
	until := time.Now().Add(8 * time.Second)
	for {
		raw, e := os.ReadFile(filepath.Join(intrusionM517QA, "terminal-watch-ready.json"))
		if e == nil {
			var v struct {
				Ready   bool
				Control string
			}
			if json.Unmarshal(raw, &v) != nil || !v.Ready || v.Control != id {
				t.Fatal("external watch")
			}
			break
		}
		if !os.IsNotExist(e) || time.Now().After(until) {
			t.Fatal("external terminal watcher not ready", e)
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop, _ := intrusionM517RootWorker(t, s, store, false)
	defer stop()
	time.Sleep(85 * time.Second)
	t.Fatal("original terminal producer was not externally killed at mandatory persisted read")
}

func TestOwnedM517NormalOriginalCoreRecoveryAndLostReplyProducer(t *testing.T) {
	s := intrusionM517Service(t)
	raw, err := os.ReadFile(filepath.Join(intrusionM517QA, "terminal-cut-ready.json"))
	if err != nil {
		t.Fatal(err)
	}
	var original struct{ ID, Attempt, Control, GuardSHA256 string }
	if json.Unmarshal(raw, &original) != nil {
		t.Fatal("original cut identity")
	}
	terminal, terminalRaw, err := s.intrusionBackendTerminalRead(original.ID)
	if err != nil || terminal.RecoveryJobID != original.Control || terminal.Attempt != original.Attempt || terminal.GuardSHA256 != original.GuardSHA256 {
		t.Fatal("real terminal survived producer death", err)
	}
	if _, pending, err := s.intrusionBackendGuardPending(); err != nil || hardeningJournalDigest(pending) != original.GuardSHA256 {
		t.Fatal("guard removed before terminal cut", err)
	}
	// A dead listener's own socket is removed only after the controller has
	// verified the original producer's pidfd death and empty descendant set.
	if err = os.Remove(filepath.Join(intrusionM517QA, "root.sock")); err != nil {
		t.Fatal(err)
	}
	store, err := core.OpenStore(filepath.Join(intrusionM517QA, "core.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	var state string
	if err = store.DB.QueryRow("SELECT state FROM runtime_jobs WHERE id=?", original.Control).Scan(&state); err != nil || state != "running" {
		t.Fatal("original actual worker state", state, err)
	}
	if err = store.Recover(); err != nil {
		t.Fatal(err)
	}
	stop, calls := intrusionM517RootWorker(t, s, store, true)
	defer stop()
	wait := func(want string) {
		t.Helper()
		until := time.Now().Add(30 * time.Second)
		for {
			if err := store.DB.QueryRow("SELECT state FROM runtime_jobs WHERE id=?", original.Control).Scan(&state); err != nil {
				t.Fatal(err)
			}
			if state == want {
				return
			}
			if time.Now().After(until) {
				t.Fatal("same original recovery worker terminal", want, state)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	wait("failed")
	responseRaw, err := os.ReadFile(filepath.Join(intrusionM517QA, "committed-response-before-drop.json"))
	if err != nil {
		t.Fatal(err)
	}
	var response struct{ Status int }
	if json.Unmarshal(responseRaw, &response) != nil || response.Status != 200 || calls.Load() != 1 {
		t.Fatal("Root did not finish before real connection drop", string(responseRaw))
	}
	if _, _, err = s.intrusionBackendGuardPending(); !os.IsNotExist(err) {
		t.Fatal("original guard did not close", err)
	}
	if err = store.RetryRuntime(original.Control, "owned-QA-explicit-retry"); err != nil {
		t.Fatal(err)
	}
	wait("succeeded")
	_, after, err := s.intrusionBackendTerminalRead(original.ID)
	if err != nil || string(after) != string(terminalRaw) || calls.Load() != 2 {
		t.Fatal("same immutable recovery replayed or changed", err, calls.Load())
	}
	var count, originalRows, schedules, executions int
	if err = store.DB.QueryRow("SELECT COUNT(*) FROM runtime_jobs").Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	if err = store.DB.QueryRow("SELECT COUNT(*) FROM runtime_jobs WHERE id=?", original.ID).Scan(&originalRows); err != nil || originalRows != 0 {
		t.Fatal("original Core producer fabricated", err)
	}
	if err = store.DB.QueryRow("SELECT COUNT(*) FROM schedules").Scan(&schedules); err != nil || schedules != 0 {
		t.Fatal("unexpected schedule", err)
	}
	if err = store.DB.QueryRow("SELECT COUNT(*) FROM schedule_runs").Scan(&executions); err != nil || executions != 0 {
		t.Fatal("unexpected scheduled execution", err)
	}
	intrusionM507Save(t, intrusionM517QA, "normal-core-recovery-result.json", map[string]any{"passed": true, "original_recovery_job": original.Control, "original_backend_job": original.ID, "original_backend_Core_rows": originalRows, "recovery_jobs": count, "same_original_worker_recovered_then_explicit_retry": true, "root_requests": calls.Load(), "terminal_SHA256": hardeningJournalDigest(after), "terminal_bytes_unchanged": true, "actual_guard_closed": true, "real_connection_reply_lost_after_Root200": true, "Core_state": state, "normal_installed_acceptance": false, "full_P0_passed": false})
}
