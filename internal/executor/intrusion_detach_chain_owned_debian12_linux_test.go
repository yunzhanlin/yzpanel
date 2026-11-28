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

const intrusionM505QA = "/var/lib/panel-m493-qa/m505-native-detach-chain-v1"

func TestOwnedM505Debian12StageProducer(t *testing.T) {
	intrusionOwnedInFlightProducer(t, intrusionM505QA)
}

func intrusionM505Service(t *testing.T, flag, token string) (*Service, *os.File, intrusionBackendGuard, []byte) {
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
	if e != nil || program != filepath.Join(intrusionM505QA, "executor.test") {
		t.Fatal("fixed program", e)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM505QA, "security")})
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
func intrusionM505Write(t *testing.T, name string, value any) {
	t.Helper()
	root, e := os.OpenRoot(intrusionM505QA)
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

func TestOwnedM505Debian12InitialDetachWorker(t *testing.T) {
	s, lock, g, raw := intrusionM505Service(t, "PANEL_OWNED_M505_INITIAL", "private-original-decision-worker")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, e := s.cleanupIntrusionTarget(ctx, lock, g, raw); e != nil {
		t.Fatal(e)
	}
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_detach" {
			intrusionM505Write(t, "initial-rpc-was-dispatched.json", map[string]any{"job": g.ID, "attempt": g.Attempt})
		}
		return run(ctx, name, args...)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	o, e := s.detachIntrusionTarget(ctx2, lock, g, raw)
	o.Close()
	t.Fatal("fixed external pre-RPC death was not reached", e, o.State)
}

func TestOwnedM505Debian12ExplicitResume(t *testing.T) {
	s, lock, g, raw := intrusionM505Service(t, "PANEL_OWNED_M505_RESUME", "private-explicit-resume")
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	original, e := os.ReadFile(filepath.Join(base, "target-detach.intent.json"))
	if e != nil {
		t.Fatal(e)
	}
	meta, e := os.Stat(filepath.Join(base, "target-detach.intent.json"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(filepath.Join(intrusionM505QA, "initial-rpc-was-dispatched.json")); !os.IsNotExist(e) {
		t.Fatal("original RPC was dispatched", e)
	}
	decisionSHA := hardeningJournalDigest(original)
	firstRaw, e := os.ReadFile(filepath.Join(base, "target-detach.resume.json"))
	if e != nil {
		t.Fatal(e)
	}
	firstMeta, e := os.Stat(filepath.Join(base, "target-detach.resume.json"))
	if e != nil {
		t.Fatal(e)
	}
	var first intrusionTargetDetachResumeIntent
	if e = json.Unmarshal(firstRaw, &first); e != nil {
		t.Fatal(e)
	}
	if first.Format != 1 || first.ID != g.ID || first.Attempt != g.Attempt || first.DecisionSHA256 != decisionSHA {
		t.Fatal("first interrupted control binding")
	}
	if _, e = os.Lstat(filepath.Join(intrusionM505QA, "first-resume-rpc-was-dispatched.json")); !os.IsNotExist(e) {
		t.Fatal("interrupted first control already dispatched", e)
	}
	control := core.ID()
	intrusionM505Write(t, "explicit-resume-control.json", map[string]any{"job": g.ID, "attempt": g.Attempt, "control_id": control, "decision_SHA256": decisionSHA})
	run := s.Config.Run
	var resumes, lateOriginal, lateFirst, lateToken atomic.Int32
	payload, _ := json.Marshal(map[string]string{"control": control})
	priorPayload, _ := json.Marshal(map[string]string{"control": first.ControlID})
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && len(args) == 6 && strings.Join(args[:5], " ") == "set sshd action nftables _panel_continue_detach" && args[5] == string(payload) {
			resumes.Add(1)
			lateOriginal.Add(1)
			out, lateErr := run(ctx, "/usr/bin/fail2ban-client", "set", "sshd", "action", "nftables", "_panel_detach")
			intrusionM505Write(t, "late-original-refusal.json", map[string]any{"refused": lateErr != nil, "out": out, "explicit_control": control})
			if lateErr == nil || !strings.Contains(out, "superseded by explicit resume") {
				return out, errors.New("late original RPC was not fenced")
			}
			lateFirst.Add(1)
			firstOut, firstErr := run(ctx, "/usr/bin/fail2ban-client", "set", "sshd", "action", "nftables", "_panel_resume_detach")
			lateToken.Add(1)
			tokenOut, tokenErr := run(ctx, "/usr/bin/fail2ban-client", "set", "sshd", "action", "nftables", "_panel_continue_detach", string(priorPayload))
			intrusionM505Write(t, "late-prior-controls-refusal.json", map[string]any{"first_refused": firstErr != nil, "first_out": firstOut, "token_refused": tokenErr != nil, "token_out": tokenOut, "prior_control": first.ControlID, "new_control": control})
			if firstErr == nil || tokenErr == nil || !strings.Contains(firstOut, "superseded") || !strings.Contains(tokenOut, "superseded") {
				return firstOut + tokenOut, errors.New("prior resume control was not fenced")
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
	if posts.Load() != 1 || resumes.Load() != 1 || lateOriginal.Load() != 1 || lateFirst.Load() != 1 || lateToken.Load() != 1 || len(outcome.ResumeChain) != 2 || outcome.Resume == nil || outcome.Resume.Sequence != 2 || outcome.Resume.PreviousControlID != first.ControlID || outcome.Resume.PreviousSHA256 != hardeningJournalDigest(firstRaw) || outcome.State != "confirmed_current_detached" || outcome.Resume == nil || outcome.Resume.ControlID != control || outcome.Result == nil || outcome.Result.Format != 2 || outcome.Result.Resume == nil || outcome.Result.Resume.ControlID != control {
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
	firstAfter, e1 := os.ReadFile(filepath.Join(base, "target-detach.resume.json"))
	firstAfterMeta, e2 := os.Stat(filepath.Join(base, "target-detach.resume.json"))
	if e1 != nil || e2 != nil || !bytes.Equal(firstRaw, firstAfter) || !intrusionCleanupRecordSame(firstMeta, firstAfterMeta) {
		t.Fatal("first interrupted control changed")
	}
	if e != nil || me != nil || re != nil || !bytes.Equal(after, original) || !intrusionCleanupRecordSame(meta, afterMeta) || !intrusionCleanupRecordSame(resultMeta, lastResult) {
		t.Fatal("original history/result metadata changed")
	}
	intrusionM505Write(t, "native-chain-result.json", map[string]any{"passed": true, "chain_length": 2, "prior_control_id": first.ControlID, "prior_control_SHA256": hardeningJournalDigest(firstRaw), "prior_control_bytes_inode_times_preserved": true, "interrupted_prior_RPC_not_dispatched": true, "late_first_resume_count": lateFirst.Load(), "late_prior_token_count": lateToken.Load(), "late_prior_controls_refused": true, "job": g.ID, "attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw), "control_id": control, "original_decision_SHA256": decisionSHA, "resume_SHA256": outcome.ResumeSHA256, "result_SHA256": outcome.ResultSHA256, "current_registered_missing_result_before_resume": true, "original_RPC_not_dispatched_before_death": true, "late_original_RPC_refused": true, "late_original_RPC_count": lateOriginal.Load(), "resume_RPC_count": resumes.Load(), "POST_count": posts.Load(), "actual_TCP_reply_dropped_after_resume": true, "GET_original_result": true, "old_decision_bytes_inode_times_preserved": true, "same_control_and_other_control_no_replay": true, "original_cleanup_history_confirmed": outcome.Current.HistoricalCommitConfirmed, "normal_Core_Root_API": false, "normal_installed_acceptance": false, "full_rollback_or_terminal": false, "full_P0_passed": false})
}

func TestOwnedM505Debian12InterruptedResumeWorker(t *testing.T) {
	s, lock, g, raw := intrusionM505Service(t, "PANEL_OWNED_M505_FIRST_RESUME", "private-first-control-worker")
	control := core.ID()
	intrusionM505Write(t, "first-resume-control.json", map[string]any{"job": g.ID, "attempt": g.Attempt, "control_id": control})
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && len(args) >= 5 && args[0] == "set" && args[1] == "sshd" && args[2] == "action" && args[3] == "nftables" && (args[4] == "_panel_resume_detach" || args[4] == "_panel_continue_detach") {
			intrusionM505Write(t, "first-resume-rpc-was-dispatched.json", map[string]any{"control_id": control})
		}
		return run(ctx, name, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	o, e := s.resumeIntrusionTargetDetachment(ctx, lock, g, raw, control)
	o.Close()
	t.Fatal("fixed external control-before-RPC death was not reached", e, o.State)
}
