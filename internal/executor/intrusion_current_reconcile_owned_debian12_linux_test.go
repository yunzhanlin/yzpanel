//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

const intrusionM516QA = "/var/lib/panel-m511-qa/m516-normal-coordinated-v1"

func intrusionM516Service(t *testing.T) (*Service, *os.File, intrusionBackendGuard, []byte, intrusionBackendProgram) {
	t.Helper()
	if os.Getenv("PANEL_OWNED_M516_NORMAL") != "debian12-normal-coordinated-recovery" {
		t.Skip("fixed normal recovery qualification")
	}
	host, e := os.Hostname()
	boot, b := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, x := os.Executable()
	if e != nil || b != nil || x != nil || os.Geteuid() != 0 || host != "lima-panel-managed-m511-debian12" || string(boot) != intrusionM511ManagerBoot+"\n" || exe != filepath.Join(intrusionM516QA, "executor.test") || intrusionTargetNetNS() != 4026531840 {
		t.Fatal("fixed normal original host/program")
	}
	program, e := intrusionBackendProgramRead(exe, false)
	if e != nil {
		t.Fatal(e)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM512QA, "security")})
	lock, e := s.intrusionMutationLockContext(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { lock.Close() })
	g, raw, e := s.intrusionBackendGuardPending()
	if e != nil || hardeningJournalDigest(raw) != "151f91869c7d0a062b30c3fe7c235127a040364fbdd38ba0d1d9adea9376d3c8" {
		t.Fatal("original guard", e)
	}
	return s, lock, g, raw, program
}
func TestOwnedM516NormalCheckpointCutProducer(t *testing.T) {
	s, lock, g, raw, program := intrusionM516Service(t)
	current, e := s.observeIntrusionBackend(context.Background())
	if e != nil || len(current.Timing.Bans) != 1 || !strings.HasPrefix(current.Timing.Bans[0], "127.0.0.11 \t") {
		t.Fatal("genuine nonempty current precondition", e)
	}
	id := core.ID()
	stat, e := os.ReadFile("/proc/self/stat")
	if e != nil {
		t.Fatal(e)
	}
	start := strings.Fields(string(stat)[strings.LastIndex(string(stat), ") ")+2:])[19]
	ready := map[string]any{"ID": g.ID, "Attempt": g.Attempt, "Control": id, "GuardSHA256": hardeningJournalDigest(raw), "ProgramSHA256": program.SHA256, "PID": os.Getpid(), "Start": start, "no_native_dispatch_yet": true}
	intrusionM507Save(t, intrusionM516QA, "recovery-cut-ready.json", ready)
	// Private QA synchronization only, outside the production method and before
	// its original30s context starts. A real external fanotify watcher will arm.
	until := time.Now().Add(8 * time.Second)
	for {
		data, e := os.ReadFile(filepath.Join(intrusionM516QA, "checkpoint-watch-ready.json"))
		if e == nil {
			var v struct {
				Control string `json:"control"`
				Ready   bool   `json:"ready"`
			}
			if json.Unmarshal(data, &v) != nil || !v.Ready || v.Control != id {
				t.Fatal("fixed external watch binding")
			}
			break
		}
		if !os.IsNotExist(e) || time.Now().After(until) {
			t.Fatal("external watcher not ready", e)
		}
		time.Sleep(10 * time.Millisecond)
	}
	status, e := s.repairIntrusionLegacyRejoined(context.Background(), lock, g, raw, id)
	t.Fatal("checkpoint-cut original producer returned without actual external SIGKILL", e, status.State)
}
func TestOwnedM516NormalNewControlRetirementProducer(t *testing.T) {
	s, lock, g, raw, program := intrusionM516Service(t)
	data, e := os.ReadFile(filepath.Join(intrusionM516QA, "recovery-cut-ready.json"))
	if e != nil {
		t.Fatal(e)
	}
	var original struct {
		Control string
		ID      string
		Attempt string
	}
	if json.Unmarshal(data, &original) != nil || original.ID != g.ID || original.Attempt != g.Attempt {
		t.Fatal("original cut control")
	}
	// Original historical checkpoint stays independently readable without any
	// live RPC/current clock/process checks, even after its worker was killed.
	run, inspect := s.Config.Run, s.Config.Inspect
	s.Config.Run = func(context.Context, string, ...string) (string, error) { t.Fatal("same control Run"); return "", nil }
	s.Config.Inspect = s.Config.Run
	var first intrusionRejoinStatus
	for i := 0; i < 2; i++ {
		v, e := s.repairIntrusionLegacyRejoined(context.Background(), lock, g, raw, original.Control)
		if e != nil || v.Checkpoint == nil || v.Dispatch != nil || v.Result != nil || v.MutationSentThisCall || v.Checkpoint.Format != 2 {
			t.Fatal("original checkpoint only", e, v)
		}
		if i == 0 {
			first = v
		} else if !reflect.DeepEqual(first, v) {
			t.Fatal("original control changed on re-read")
		}
	}
	s.Config.Run, s.Config.Inspect = run, inspect
	current, e := s.observeIntrusionBackend(context.Background())
	if e != nil || len(current.Timing.Bans) != 1 || !strings.HasPrefix(current.Timing.Bans[0], "127.0.0.11 \t") {
		t.Fatal("current protection after actual old worker death", e)
	}
	id := core.ID()
	intrusionM507Save(t, intrusionM516QA, "recovery-new-ready.json", map[string]any{"control": id, "PID": os.Getpid(), "program_SHA256": program.SHA256, "original_cut_control": original.Control})
	result, e := s.repairIntrusionLegacyRejoined(context.Background(), lock, g, raw, id)
	if e != nil {
		t.Fatal(e)
	}
	if result.Checkpoint == nil || result.Dispatch == nil || result.Result == nil || !result.MutationSentThisCall || !result.Result.NativeCommitConfirmed || result.Checkpoint.Format != 2 || result.Checkpoint.Operation != "retire-exact-original-and-current-duplicates" || result.Checkpoint.OriginalOrphans == nil || len(result.Checkpoint.OriginalOrphans.Removals) != 2 || result.OriginalGuardReleased || result.GlobalTerminalWritten || result.Result.OriginalResultState != "partial_unknown" {
		t.Fatal("actual new control exact retirement", result)
	}
	// A successful original control also remains observe-only.
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("successful same control Run")
		return "", nil
	}
	s.Config.Inspect = s.Config.Run
	for i := 0; i < 2; i++ {
		v, e := s.repairIntrusionLegacyRejoined(context.Background(), lock, g, raw, id)
		if e != nil || v.Result == nil || v.MutationSentThisCall || !reflect.DeepEqual(v.Result, result.Result) {
			t.Fatal("successful original result read", e)
		}
	}
	s.Config.Run, s.Config.Inspect = run, inspect
	until := time.Now().Add(3 * time.Second)
	for {
		out, e := s.Config.Inspect(context.Background(), "/usr/bin/python3", "-I", "-B", "-c", intrusionReadOnlyBatchScript, current.Legacy.PID, "legacy-action")
		if e == nil {
			v, e := intrusionLegacyActionDecode([]byte(out), current.Legacy.PID, current.Legacy.ProcessStart)
			if e == nil && reflect.DeepEqual(v, current.Legacy) {
				break
			}
		}
		if time.Now().After(until) {
			t.Fatal("original mapping not removed after close", e)
		}
		time.Sleep(10 * time.Millisecond)
	}
	after, e := s.observeIntrusionBackend(context.Background())
	if e != nil || !reflect.DeepEqual(after, current) {
		t.Fatal("actual original ticket/config after cleanup", e)
	}
	if _, saved, e := s.intrusionBackendGuardPending(); e != nil || !reflect.DeepEqual(saved, raw) {
		t.Fatal("original guard changed", e)
	}
	intrusionM507Save(t, intrusionM516QA, "normal-recovery-result.json", map[string]any{"passed": true, "original_cut_control": original.Control, "new_control": id, "result": result, "original_current_before": current, "original_current_after": after, "normal_systemd_no_adapter": true, "normal_Root_path_fixed_production_RPC": true, "same_original_controls_read_only": true, "no_global_terminal_or_Core_API": true, "full_P0_passed": false, "current_ticket_count": strconv.Itoa(len(current.Timing.Bans))})
}
