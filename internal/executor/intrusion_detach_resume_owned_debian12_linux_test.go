//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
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

const intrusionM504QA = "/var/lib/panel-m493-qa/m504-native-detach-resume-v1"

func TestOwnedM504Debian12StageProducer(t *testing.T) {
	intrusionOwnedInFlightProducer(t, intrusionM504QA)
}

func intrusionM504Service(t *testing.T, flag, token string) (*Service, *os.File, intrusionBackendGuard, []byte) {
	t.Helper()
	if os.Getenv(flag) != token {
		t.Skip("fixed private resume scenario only")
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
	if e != nil || program != filepath.Join(intrusionM504QA, "executor.test") {
		t.Fatal("fixed program", e)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM504QA, "security")})
	run := s.Config.Run
	pid := os.Getenv("PANEL_OWNED_M497_F2B_PID")
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/systemctl" && strings.Join(args, " ") == "show fail2ban.service --property=MainPID,ActiveState" {
			return "MainPID=" + pid + "\nActiveState=active\n", nil
		}
		return run(ctx, name, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	lock, e := s.intrusionMutationLockContext(ctx)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { lock.Close() })
	g, raw, e := s.intrusionBackendGuardPending()
	if e != nil {
		t.Fatal(e)
	}
	return s, lock, g, raw
}
func intrusionM504Write(t *testing.T, name string, value any) {
	t.Helper()
	root, e := os.OpenRoot(intrusionM504QA)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	b, e := json.MarshalIndent(value, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = intrusionBackendExclusiveWrite(root, name, append(b, '\n')); e != nil {
		t.Fatal(e)
	}
}

func TestOwnedM504Debian12InitialDetachWorker(t *testing.T) {
	s, lock, g, raw := intrusionM504Service(t, "PANEL_OWNED_M504_INITIAL", "private-original-decision-worker")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, e := s.cleanupIntrusionTarget(ctx, lock, g, raw); e != nil {
		t.Fatal(e)
	}
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_detach" {
			intrusionM504Write(t, "initial-rpc-was-dispatched.json", map[string]any{"job": g.ID, "attempt": g.Attempt})
		}
		return run(ctx, name, args...)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	o, e := s.detachIntrusionTarget(ctx2, lock, g, raw)
	o.Close()
	t.Fatal("fixed external pre-RPC death was not reached", e, o.State)
}

func TestOwnedM504Debian12ExplicitResume(t *testing.T) {
	s, lock, g, raw := intrusionM504Service(t, "PANEL_OWNED_M504_RESUME", "private-explicit-resume")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	before, e := s.observeIntrusionTargetDetachment(ctx, lock, g, raw)
	if e != nil {
		t.Fatal(e)
	}
	if before.State != "current_registered_result_unknown" || before.ResultState != "missing" || before.Resume != nil {
		before.Close()
		t.Fatal("original decision/current ambiguity", before.State)
	}
	decisionSHA := before.DecisionSHA256
	before.Close()
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	original, e := os.ReadFile(filepath.Join(base, "target-detach.intent.json"))
	if e != nil {
		t.Fatal(e)
	}
	meta, e := os.Stat(filepath.Join(base, "target-detach.intent.json"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(filepath.Join(intrusionM504QA, "initial-rpc-was-dispatched.json")); !os.IsNotExist(e) {
		t.Fatal("original RPC was dispatched", e)
	}
	control := core.ID()
	intrusionM504Write(t, "explicit-resume-control.json", map[string]any{"job": g.ID, "attempt": g.Attempt, "control_id": control, "decision_SHA256": decisionSHA})
	run := s.Config.Run
	var resumes, lateOriginal atomic.Int32
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_resume_detach" {
			resumes.Add(1)
			lateOriginal.Add(1)
			out, lateErr := run(ctx, "/usr/bin/fail2ban-client", "set", "sshd", "action", "nftables", "_panel_detach")
			intrusionM504Write(t, "late-original-refusal.json", map[string]any{"refused": lateErr != nil, "out": out, "explicit_control": control})
			if lateErr == nil || !strings.Contains(out, "superseded by explicit resume") {
				return out, errors.New("late original RPC was not fenced")
			}
		}
		return run(ctx, name, args...)
	}
	var posts atomic.Int32
	var outcome intrusionTargetDetachObservation
	var operationErr error
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			if posts.Add(1) != 1 {
				http.Error(w, "duplicate", 409)
				return
			}
			operation, stop := context.WithTimeout(context.Background(), 30*time.Second)
			outcome, operationErr = s.resumeIntrusionTargetDetachment(operation, lock, g, raw, control)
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
				http.Error(w, "original result unavailable", 409)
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
	if transportErr == nil || operationErr != nil {
		t.Fatal("actual explicit resume and lost TCP reply", transportErr, operationErr)
	}
	if posts.Load() != 1 || resumes.Load() != 1 || lateOriginal.Load() != 1 || outcome.State != "confirmed_current_detached" || outcome.Resume == nil || outcome.Resume.ControlID != control || outcome.Result == nil || outcome.Result.Format != 2 || outcome.Result.Resume == nil || outcome.Result.Resume.ControlID != control {
		t.Fatal("explicit control result", outcome.State)
	}
	result, e := os.ReadFile(filepath.Join(base, "target-detach.result.json"))
	if e != nil {
		t.Fatal(e)
	}
	resultMeta, e := os.Stat(filepath.Join(base, "target-detach.result.json"))
	if e != nil {
		t.Fatal(e)
	}
	response, e = client.Get(server.URL)
	if e != nil {
		t.Fatal(e)
	}
	get, e := io.ReadAll(response.Body)
	response.Body.Close()
	if e != nil || !bytes.Equal(get, result) {
		t.Fatal("GET original result", e)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	for _, id := range []string{control, core.ID()} {
		o, e := s.resumeIntrusionTargetDetachment(ctx2, lock, g, raw, id)
		o.Close()
		if e == nil || resumes.Load() != 1 {
			t.Fatal("explicit control replayed", e)
		}
	}
	observed, e := s.observeIntrusionTargetDetachment(ctx2, lock, g, raw)
	if e != nil {
		t.Fatal(e)
	}
	if observed.State != "confirmed_current_detached" || observed.DecisionSHA256 != decisionSHA || observed.Resume.ControlID != control {
		observed.Close()
		t.Fatal("original result observe", observed.State)
	}
	observed.Close()
	after, e := os.ReadFile(filepath.Join(base, "target-detach.intent.json"))
	afterMeta, me := os.Stat(filepath.Join(base, "target-detach.intent.json"))
	lastResult, re := os.Stat(filepath.Join(base, "target-detach.result.json"))
	if e != nil || me != nil || re != nil || !bytes.Equal(after, original) || !intrusionCleanupRecordSame(meta, afterMeta) || !intrusionCleanupRecordSame(resultMeta, lastResult) {
		t.Fatal("original history/result metadata changed")
	}
	intrusionM504Write(t, "native-resume-result.json", map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw), "control_id": control, "original_decision_SHA256": decisionSHA, "resume_SHA256": outcome.ResumeSHA256, "result_SHA256": outcome.ResultSHA256, "current_registered_missing_result_before_resume": true, "original_RPC_not_dispatched_before_death": true, "late_original_RPC_refused": true, "late_original_RPC_count": lateOriginal.Load(), "resume_RPC_count": resumes.Load(), "POST_count": posts.Load(), "actual_TCP_reply_dropped_after_resume": true, "GET_original_result": true, "old_decision_bytes_inode_times_preserved": true, "same_control_and_other_control_no_replay": true, "original_cleanup_history_confirmed": outcome.Current.HistoricalCommitConfirmed, "normal_Core_Root_API": false, "normal_installed_acceptance": false, "full_rollback_or_terminal": false, "full_P0_passed": false})
}
