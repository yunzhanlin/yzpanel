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

	"local/panel/internal/core"
)

const intrusionM506QA = "/var/lib/panel-m493-qa/m506-native-detach-current-v1"
const intrusionM506RetryQA = "/var/lib/panel-m493-qa/m506-native-detach-current-v2"

func intrusionM506Directory(t *testing.T) string {
	t.Helper()
	program, e := os.Executable()
	if e != nil || (program != filepath.Join(intrusionM506QA, "executor.test") && program != filepath.Join(intrusionM506RetryQA, "executor.test")) {
		t.Fatal("fixed current program", e)
	}
	return filepath.Dir(program)
}

func TestOwnedM506Debian12StageProducer(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M497_NATIVE") != "debian12-private-original-inflight" {
		t.Skip("fixed private stage producer")
	}
	intrusionOwnedInFlightProducer(t, intrusionM506Directory(t))
}

func TestOwnedM506Debian12CurrentConfirmation(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M506_CURRENT") != "private-original-result-write-denial" {
		t.Skip("fixed private current-confirmation scenario")
	}
	if e := intrusionM497Machine(); e != nil {
		t.Fatal(e)
	}
	for _, ns := range []string{"pid", "mnt", "net"} {
		actual, e := os.Readlink("/proc/self/ns/" + ns)
		if e != nil || actual == os.Getenv("PANEL_OWNED_M497_HOST_"+strings.ToUpper(ns)) || os.Getenv("PANEL_OWNED_M497_HOST_"+strings.ToUpper(ns)) == "" {
			t.Fatal("private namespace", ns)
		}
	}
	baseQA := intrusionM506Directory(t)
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(baseQA, "security")})
	run := s.Config.Run
	var detachRPC, otherRPC atomic.Int32
	var actualRPCOut, actualRPCErr string
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/systemctl" && strings.Join(args, " ") == "show fail2ban.service --property=MainPID,ActiveState" {
			return "MainPID=" + os.Getenv("PANEL_OWNED_M497_F2B_PID") + "\nActiveState=active\n", nil
		}
		if name == "/usr/bin/fail2ban-client" && strings.Contains(strings.Join(args, " "), "_panel_") {
			if strings.Join(args, " ") != "set sshd action nftables _panel_detach" {
				otherRPC.Add(1)
			} else {
				detachRPC.Add(1)
			}
			out, err := run(ctx, name, args...)
			actualRPCOut = out
			if err != nil {
				actualRPCErr = err.Error()
			}
			return out, err
		}
		return run(ctx, name, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	lock, e := s.intrusionMutationLockContext(ctx)
	cancel()
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	g, raw, e := s.intrusionBackendGuardPending()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	_, e = s.cleanupIntrusionTarget(ctx, lock, g, raw)
	cancel()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	o, e := s.detachIntrusionTarget(ctx, lock, g, raw)
	o.Close()
	cancel()
	if e == nil || actualRPCErr == "" || detachRPC.Load() != 1 || o.State != "current_detached_result_unknown" || o.Result != nil || o.ResultState != "partial_unknown" {
		t.Fatal("actual result creation denial did not leave detached unknown", e, actualRPCErr, actualRPCOut, o.State)
	}
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	resultPath := filepath.Join(base, "target-detach.result.json")
	oldResult, e := os.ReadFile(resultPath)
	oldInfo, se := os.Stat(resultPath)
	if e != nil || se != nil || len(oldResult) != 0 || oldInfo.Size() != 0 {
		t.Fatal("original denied result not retained empty", e)
	}
	control := core.ID()
	var posts atomic.Int32
	done := make(chan struct{})
	var confirmed intrusionTargetDetachObservation
	var confirmErr error
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			if posts.Add(1) != 1 {
				http.Error(w, "duplicate", 409)
				return
			}
			ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
			confirmed, confirmErr = s.confirmCurrentIntrusionTargetDetachment(ctx, lock, g, raw, control)
			confirmed.Close()
			stop()
			close(done)
			c, _, e := w.(http.Hijacker).Hijack()
			if e == nil {
				c.Close()
			}
			return
		}
		data, e := os.ReadFile(filepath.Join(base, intrusionDetachCurrentName))
		if e != nil {
			http.Error(w, "not published", 409)
			return
		}
		w.Write(data)
	}))
	defer server.Close()
	client := &http.Client{Timeout: 35 * time.Second}
	response, transportErr := client.Post(server.URL, "application/json", nil)
	if response != nil {
		response.Body.Close()
	}
	<-done
	if transportErr == nil || confirmErr != nil || confirmed.State != "confirmed_current_detached_by_explicit_observation" || confirmed.Result != nil || confirmed.CurrentConfirmation == nil || confirmed.CurrentConfirmation.HistoricalDetachConfirmed {
		t.Fatal("explicit current result and actual TCP loss", confirmErr, transportErr, confirmed.State)
	}
	file := filepath.Join(base, intrusionDetachCurrentName)
	saved, e := os.ReadFile(file)
	meta, me := os.Stat(file)
	if e != nil || me != nil {
		t.Fatal(e, me)
	}
	response, e = client.Get(server.URL)
	if e != nil {
		t.Fatal(e)
	}
	get, e := io.ReadAll(response.Body)
	response.Body.Close()
	if e != nil || !bytes.Equal(saved, get) {
		t.Fatal("GET original current-only confirmation", e)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	again, e := s.confirmCurrentIntrusionTargetDetachment(ctx, lock, g, raw, control)
	again.Close()
	cancel()
	if e != nil || detachRPC.Load() != 1 || otherRPC.Load() != 0 || posts.Load() != 1 {
		t.Fatal("same explicit current confirmation replayed mutation", e)
	}
	after, _ := os.ReadFile(file)
	afterMeta, _ := os.Stat(file)
	lastResult, _ := os.ReadFile(resultPath)
	lastInfo, _ := os.Stat(resultPath)
	if !bytes.Equal(after, saved) || !intrusionCleanupRecordSame(meta, afterMeta) || !bytes.Equal(lastResult, oldResult) || !intrusionCleanupRecordSame(oldInfo, lastInfo) {
		t.Fatal("original unknown result or current confirmation rewritten")
	}
	proof := map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "control_id": control, "guard_SHA256": hardeningJournalDigest(raw), "current_confirmation_SHA256": hardeningJournalDigest(saved), "original_result_state": confirmed.ResultState, "original_result_SHA256": confirmed.ResultSHA256, "original_empty_result_bytes_inode_times_preserved": true, "current_confirmation_bytes_inode_times_preserved": true, "historical_detach_confirmed": false, "actual_detach_RPC_error": actualRPCErr, "actual_detach_RPC_out": actualRPCOut, "detach_RPC_count": detachRPC.Load(), "resume_or_other_RPC_count": otherRPC.Load(), "POST_count": posts.Load(), "actual_TCP_reply_dropped_after_current_confirmation": true, "GET_original_confirmation": true, "normal_Core_Root_API": false, "full_rollback_or_terminal": false, "full_P0_passed": false}
	encoded, _ := json.MarshalIndent(proof, "", "  ")
	root, e := os.OpenRoot(baseQA)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	if e = intrusionBackendExclusiveWrite(root, "native-current-result.json", append(encoded, '\n')); e != nil {
		t.Fatal(e)
	}
}
