//go:build linux

package executor

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"local/panel/internal/core"
)

//go:embed testdata/m495-native-open-permission.py
var intrusionM495PermissionProbe string

func TestOwnedM495Debian12PartialTicketFailureAndLostReply(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M495_NATIVE") != "debian12-private-ticket-failure" {
		t.Skip("explicit new-machine actual-ticket component only")
	}
	const base = "/var/lib/panel-m493-qa/native-ticket-failure-v1"
	host, err := os.Hostname()
	boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || bootErr != nil || os.Geteuid() != 0 || host != "lima-panel-backend-m493-debian12" || string(boot) != "3ae4fe33-de61-4a02-8021-b042a1a88257\n" || os.Getenv("PANEL_OWNED_M495_BASE") != base {
		t.Fatal("exact private machine/boot/base required")
	}
	for _, ns := range []string{"net", "pid", "mnt"} {
		value, e := os.Readlink("/proc/self/ns/" + ns)
		original := os.Getenv("PANEL_OWNED_M495_HOST_" + strings.ToUpper(ns))
		if e != nil || original == "" || original == value {
			t.Fatal("private original namespace missing", ns)
		}
	}
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID()), 85*time.Second)
	defer cancel()
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(base, "security"), StateDir: filepath.Join(base, "state"), SitesDir: filepath.Join(base, "sites"), ConfDir: filepath.Join(base, "conf")})
	pid, start := os.Getenv("PANEL_OWNED_M495_F2B_PID"), os.Getenv("PANEL_OWNED_M495_F2B_START")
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
	p, prepared, err := s.prepareIntrusionBackendPlan(ctx, lock)
	if err != nil {
		t.Fatal(err)
	}
	kernel, err := s.readIntrusionBackendKernel(ctx, lock, p, prepared)
	if err != nil || len(kernel.CurrentTiming.Bans) != 2 {
		t.Fatal("current actual kernel/bans", err)
	}
	g := intrusionBackendGuard{Format: 1, Kind: "legacy-iptables-to-nftables", ID: p.ID, Attempt: core.ID(), StartedAt: core.Now(), Preparation: prepared, Kernel: kernel}
	raw, err := s.intrusionBackendGuardStore(lock, g)
	if err != nil {
		t.Fatal(err)
	}
	source, err := renderIntrusionTicketAction(g, raw)
	if err != nil {
		t.Fatal(err)
	}
	operation, _, err := s.intrusionBackendOperationRoot(g, false)
	if err != nil {
		t.Fatal(err)
	}
	defer operation.Close()
	anchor, err := s.intrusionJournalRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer anchor.Close()
	tickets, _, err := intrusionBackendOpenPrivate(anchor, intrusionBackendTicketDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer tickets.Close()
	moduleRoot, created, err := intrusionBackendOpenPrivate(tickets, intrusionBackendOperationName(g), true)
	if err != nil || !created {
		t.Fatal("new private module directory", err)
	}
	defer moduleRoot.Close()
	if err = intrusionBackendExclusiveWrite(moduleRoot, "ticket-action.py", source); err != nil {
		t.Fatal(err)
	}
	module := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "ticket-action.py")
	call := func(phase string) []byte {
		t.Helper()
		result, e := RunCommand(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionProcessIdentityScript+"\n"+intrusionM494TicketProbe, pid, start, phase, module)
		if e != nil {
			t.Fatal("actual current-ticket component", phase, e, result)
		}
		if e = os.WriteFile(filepath.Join(base, "ticket-"+phase+"-"+core.ID()+".json"), []byte(result), 0600); e != nil {
			t.Fatal(e)
		}
		return []byte(result)
	}
	if err = s.intrusionBackendIntentStore(lock, g, raw, "stage"); err != nil {
		t.Fatal(err)
	}
	call("stage")
	if err = s.intrusionBackendIntentStore(lock, g, raw, "transfer"); err != nil {
		t.Fatal(err)
	}
	// A separate test-only process uses a real Linux permission event on this
	// one original guard inode. It denies the next guard open only after the
	// first native IPv4 ban has durably completed. No production fault switch.
	watcherLog, err := os.OpenFile(filepath.Join(base, "open-permission.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	guardPath := filepath.Join(s.Config.SecurityDir, intrusionBackendOperations, intrusionBackendOperationName(g), "guard.json")
	receiptPath := filepath.Join(filepath.Dir(module), "ticket-handoff.json")
	watcher := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionProcessIdentityScript+"\n"+intrusionM495PermissionProbe, guardPath, receiptPath, pid, start, hardeningJournalDigest(raw))
	watcher.Stdout, watcher.Stderr = watcherLog, watcherLog
	if err = watcher.Start(); err != nil {
		watcherLog.Close()
		t.Fatal(err)
	}
	watcherLog.Close()
	watchDone := make(chan error, 1)
	go func() { watchDone <- watcher.Wait() }()
	watchFinished := false
	defer func() {
		if !watchFinished {
			_ = watcher.Process.Kill()
			<-watchDone
		}
	}()
	readyPath := filepath.Join(base, "open-permission-ready.json")
	readyDeadline := time.Now().Add(4 * time.Second)
	for {
		if _, e := os.Stat(readyPath); e == nil {
			break
		}
		if time.Now().After(readyDeadline) {
			t.Fatal("original permission listener not ready")
		}
		select {
		case e := <-watchDone:
			watchFinished = true
			t.Fatal("original permission listener exited", e)
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	var ready struct {
		PID int `json:"PID"`
	}
	readyRaw, e := os.ReadFile(readyPath)
	if e != nil || json.Unmarshal(readyRaw, &ready) != nil || ready.PID != watcher.Process.Pid {
		t.Fatal("original listener identity", e)
	}
	// A private HTTP adapter executes the single original request, then closes
	// the real TCP connection AFTER the original module result is durable.
	// This is not a resident Core/Root API acceptance claim.
	type wireResult struct {
		raw []byte
		err error
	}
	resultChannel := make(chan wireResult, 1)
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || posts.Add(1) != 1 {
			http.Error(w, "unexpected duplicate", 409)
			return
		}
		out, e := RunCommand(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionProcessIdentityScript+"\n"+intrusionM494TicketProbe, pid, start, "handoff", module)
		resultChannel <- wireResult{[]byte(out), e}
		connection, _, e := w.(http.Hijacker).Hijack()
		if e == nil {
			connection.Close()
		}
	}))
	defer server.Close()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 15 * time.Second}
	response, dropErr := client.Post(server.URL+"/original-handoff", "application/json", nil)
	if response != nil {
		response.Body.Close()
	}
	if dropErr == nil || ctx.Err() != nil {
		t.Fatal("private committed result did not lose its real TCP reply", dropErr, ctx.Err())
	}
	var original wireResult
	select {
	case original = <-resultChannel:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if original.err != nil {
		t.Fatal("original module call failed outside the expected result", original.err, string(original.raw))
	}
	if err = os.WriteFile(filepath.Join(base, "private-http-original-result.json"), original.raw, 0600); err != nil {
		t.Fatal(err)
	}
	if posts.Load() != 1 {
		t.Fatal("HTTP request automatically replayed")
	}
	if err = <-watchDone; err != nil {
		watchFinished = true
		t.Fatal("original denial listener failed", err)
	}
	watchFinished = true
	var got struct {
		Result struct {
			State       string   `json:"state"`
			Completed   []string `json:"completed"`
			Dispatching *string  `json:"dispatching"`
			Error       struct {
				Type      string `json:"type"`
				Message   string `json:"message"`
				Bytes     int    `json:"message_bytes"`
				SHA       string `json:"message_sha256"`
				Truncated bool   `json:"message_truncated"`
				Errno     int    `json:"errno"`
			} `json:"error"`
		} `json:"result"`
	}
	if json.Unmarshal(original.raw, &got) != nil || got.Result.State != "needs_attention" || len(got.Result.Completed) != 1 || got.Result.Completed[0] != "127.0.0.3" || got.Result.Dispatching != nil {
		t.Fatal("not the actual partial original result", string(original.raw))
	}
	cause := got.Result.Error
	if cause.Type != "builtins.PermissionError" || cause.Errno != 1 || cause.Truncated || cause.Bytes != len([]byte(cause.Message)) || cause.SHA != hardeningJournalDigest([]byte(cause.Message)) || !strings.Contains(cause.Message, guardPath) {
		t.Fatal("original EPERM cause not retained", fmt.Sprintf("%+v", cause))
	}
	partial, err := s.readIntrusionBackendPhase(ctx, lock, g, raw, "staged")
	if err != nil || len(partial.Kernel.TargetBans) != 1 || partial.Kernel.TargetBans[0].String() != "127.0.0.3" {
		t.Fatal("original full old protection or exact partial target changed", err)
	}
	partialRaw, err := json.MarshalIndent(partial, "", "  ")
	if err != nil || os.WriteFile(filepath.Join(base, "partial-phase.json"), partialRaw, 0600) != nil {
		t.Fatal("partial phase evidence", err)
	}
	receipt, err := moduleRoot.ReadFile("ticket-handoff.json")
	if err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := moduleRoot.Stat("ticket-handoff.json")
	if err != nil {
		t.Fatal(err)
	}
	call("handoff")
	call("read")
	again, err := moduleRoot.ReadFile("ticket-handoff.json")
	afterInfo, statErr := moduleRoot.Stat("ticket-handoff.json")
	if err != nil || statErr != nil || !bytes.Equal(receipt, again) || !intrusionUpgradeSame(beforeInfo, afterInfo) {
		t.Fatal("partial original result rewritten or replayed", err, statErr)
	}
	if _, err = s.readIntrusionBackendPhase(ctx, lock, g, raw, "staged"); err != nil {
		t.Fatal("repeated request changed actual protection", err)
	}
	proof := map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw), "module_SHA256": hardeningJournalDigest(source), "receipt_SHA256": hardeningJournalDigest(receipt), "exact_original_cause": true, "partial_first_native_ban_only": true, "real_kernel_open_denial": true, "actual_HTTP_TCP_reply_dropped": true, "private_HTTP_adapter_only": true, "HTTP_POST_count": posts.Load(), "original_result_bytes_inode_metadata_unchanged": true, "same_attempt_no_native_replay": true, "full_old_protection_retained": true, "independent_recovery": false, "normal_product_controller": false, "private_PID_adapter": true, "normal_installed_acceptance": false, "full_P0_passed": false}
	data, err := json.MarshalIndent(proof, "", "  ")
	if err != nil || os.WriteFile(filepath.Join(base, "native-go-result.json"), append(data, '\n'), 0600) != nil {
		t.Fatal("component proof", err)
	}
}
