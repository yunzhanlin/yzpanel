//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const intrusionM507QA = "/var/lib/panel-m493-qa/m507-native-rejoined-v1"
const intrusionM507RetryQA = "/var/lib/panel-m493-qa/m507-native-rejoined-v2"
const intrusionM508DiagnosticQA = "/var/lib/panel-m493-qa/m508-native-rejoined-diagnostic-v1"

func intrusionM507Directory(t *testing.T) string {
	t.Helper()
	program, e := os.Executable()
	if e != nil || program != filepath.Join(intrusionM507QA, "executor.test") && program != filepath.Join(intrusionM507RetryQA, "executor.test") && program != filepath.Join(intrusionM508DiagnosticQA, "executor.test") && program != filepath.Join(intrusionM510QA, "executor.test") && program != filepath.Join(intrusionM510RetryQA, "executor.test") {
		t.Fatal("fixed private program", e)
	}
	return filepath.Dir(program)
}

func TestOwnedM507Debian12StageProducer(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M497_NATIVE") != "debian12-private-original-inflight" {
		t.Skip("fixed private stage producer")
	}
	intrusionOwnedInFlightProducer(t, intrusionM507Directory(t))
}

func intrusionM507Service(t *testing.T, flag, token string) (*Service, *os.File, intrusionBackendGuard, []byte, string) {
	t.Helper()
	if os.Getenv(flag) != token {
		t.Skip("fixed private new-service qualification")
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
	base := intrusionM507Directory(t)
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(base, "security")})
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/systemctl" && strings.Join(args, " ") == "show fail2ban.service --property=MainPID,ActiveState" {
			return "MainPID=" + os.Getenv("PANEL_OWNED_M497_F2B_PID") + "\nActiveState=active\n", nil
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
	return s, lock, g, raw, base
}

func intrusionM507Save(t *testing.T, base, leaf string, value any) {
	t.Helper()
	r, e := os.OpenRoot(base)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	b, e := json.MarshalIndent(value, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = intrusionBackendExclusiveWrite(r, leaf, append(b, '\n')); e != nil {
		t.Fatal(e)
	}
}

func TestOwnedM507Debian12OriginalDaemonDeath(t *testing.T) {
	s, lock, g, raw, base := intrusionM507Service(t, "PANEL_OWNED_M507_OLD", "private-original-daemon-result-death")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	_, e := s.cleanupIntrusionTarget(ctx, lock, g, raw)
	cancel()
	if e != nil {
		t.Fatal(e)
	}
	run := s.Config.Run
	rpcs := 0
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_detach" {
			rpcs++
		}
		return run(ctx, name, args...)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	o, operationErr := s.detachIntrusionTarget(ctx, lock, g, raw)
	o.Close()
	cancel()
	if operationErr == nil || rpcs != 1 {
		t.Fatal("dead original daemon was treated as complete", operationErr, rpcs)
	}
	state, e := s.intrusionOriginalProcessGone(g.Kernel.CurrentTiming.PID, g.Kernel.CurrentTiming.ProcessStart)
	if e != nil {
		t.Fatal("actual original process not dead", e)
	}
	module := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	result, e := os.ReadFile(filepath.Join(module, "target-detach.result.json"))
	if e != nil || len(result) != 0 {
		t.Fatal("original empty result not retained", e)
	}
	intrusionM507Save(t, base, "original-daemon-death-result.json", map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "original_PID": g.Kernel.CurrentTiming.PID, "original_start": g.Kernel.CurrentTiming.ProcessStart, "original_RPC_count": rpcs, "old_service_completion_refused": true, "original_operation_error": operationErr.Error(), "old_identity_state": state, "original_result_SHA256": hardeningJournalDigest(result), "normal_Core_Root_API": false})
}

func TestOwnedM507Debian12RejoinedObservation(t *testing.T) {
	s, lock, g, raw, base := intrusionM507Service(t, "PANEL_OWNED_M507_NEW", "private-normal-start-new-lifetime")
	before := intrusionCleanupObservationFiles(t, s)
	run := s.Config.Run
	mutations := 0
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && len(args) > 0 && args[0] != "get" {
			mutations++
		}
		return run(ctx, name, args...)
	}
	// Fixed TEST-ONLY diagnostic: retain the actual unmodified observer RPC and
	// complete kernel output BEFORE returning its error and BEFORE QA cleanup.
	// No extra sampling, retries, rule changes or acceptance exceptions.
	if base == intrusionM508DiagnosticQA {
		sequence := 0
		wrap := func(kind string, original Command) Command {
			return func(ctx context.Context, name string, args ...string) (string, error) {
				output, err := original(ctx, name, args...)
				sequence++
				errorText := ""
				if err != nil {
					errorText = err.Error()
				}
				intrusionM507Save(t, base, fmt.Sprintf("m508-observer-command-%03d.json", sequence), map[string]any{"kind": kind, "name": name, "args": args, "output": output, "output_sha256": hardeningJournalDigest([]byte(output)), "error": errorText, "observed_at": time.Now().UTC().Format(time.RFC3339Nano)})
				return output, err
			}
		}
		s.Config.Run = wrap("Run", s.Config.Run)
		s.Config.Inspect = wrap("Inspect", s.Config.Inspect)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	o, e := s.observeIntrusionBackendRejoined(ctx, lock, g, raw)
	cancel()
	if base == intrusionM508DiagnosticQA {
		errorText := ""
		if e != nil {
			errorText = e.Error()
		}
		intrusionM507Save(t, base, "m508-observer-return.json", map[string]any{"error": errorText, "product_admission_passed": e == nil, "observation": o, "guard_sha256": hardeningJournalDigest(raw), "mutation_commands": mutations, "normal_Core_Root_API": false})
	}
	if e != nil {
		t.Fatal(e)
	}
	defer o.Close()
	if o.State != "new_service_legacy_coverage_observed_not_recovery_commit" || o.Current.Legacy.PID != os.Getenv("PANEL_OWNED_M497_F2B_PID") || o.Current.Legacy.ProcessStart != os.Getenv("PANEL_OWNED_M497_F2B_START") || o.Current.Legacy.PID == g.Kernel.CurrentTiming.PID && o.Current.Legacy.ProcessStart == g.Kernel.CurrentTiming.ProcessStart || o.MutationAuthorized || o.ServiceRestartedByObserver || o.HistoricalDetachConfirmed || o.Original.Result != nil || o.Original.ResultState != "partial_unknown" || o.CurrentKernel.TargetPresent || mutations != 0 {
		t.Fatal("new lifetime observation changed history or authorized mutation", o.State)
	}
	if len(o.Current.Timing.Bans) != 2 || !bytes.Equal(mustIntrusionM507JSON(t, o.Current.Timing.Bans), mustIntrusionM507JSON(t, g.Kernel.CurrentTiming.Bans)) {
		t.Fatal("real restored lifetimes differ from original read-only labels")
	}
	for name, old := range before {
		if intrusionCleanupObservationFiles(t, s)[name] != old {
			t.Fatal("new service observation changed original history", name)
		}
	}
	intrusionM507Save(t, base, "native-rejoined-result.json", map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw), "observation": o, "original_two_lifetimes_preserved": true, "old_history_bytes_inodes_times_preserved": true, "mutation_commands": mutations, "new_service_started_by_QA_standard_package_command_not_observer": true, "normal_Core_Root_API": false, "full_rollback_or_terminal": false, "full_P0_passed": false})
}

func mustIntrusionM507JSON(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
