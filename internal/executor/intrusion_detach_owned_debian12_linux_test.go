//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const intrusionM502QA = "/var/lib/panel-m493-qa/m502-native-detach-v1"

func TestOwnedM502Debian12Producer(t *testing.T) { intrusionOwnedInFlightProducer(t, intrusionM502QA) }

func TestOwnedM502Debian12Detachment(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M502_READ") != "private-original-action-detachment" {
		t.Skip("fixed private detachment only")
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
	if e != nil || program != filepath.Join(intrusionM502QA, "executor.test") {
		t.Fatal("fixed program", e)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM502QA, "security")})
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
	defer lock.Close()
	g, raw, e := s.intrusionBackendGuardPending()
	if e != nil {
		t.Fatal(e)
	}
	cleanup, e := s.cleanupIntrusionTarget(ctx, lock, g, raw)
	if e != nil {
		t.Fatal("original cleanup", e)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	o, e := s.detachIntrusionTarget(ctx2, lock, g, raw)
	if e != nil {
		t.Fatal("actual original detachment", e)
	}
	if o.State != "confirmed_current_detached" || o.Result == nil || o.Result.NativeCalled || o.Result.TicketsMutated || !o.Result.OldMappingUnchanged || !o.Current.HistoricalCommitConfirmed {
		t.Fatal("actual detach result", o.State)
	}
	decisionSHA, resultSHA := o.DecisionSHA256, o.ResultSHA256
	o.Close()
	if _, e = s.detachIntrusionTarget(ctx2, lock, g, raw); e == nil {
		t.Fatal("repeat detach not refused")
	}
	ctx3, cancel3 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel3()
	for n := 0; n < 2; n++ {
		o, e = s.observeIntrusionTargetDetachment(ctx3, lock, g, raw)
		if e != nil {
			t.Fatal("same original read", e)
		}
		if o.State != "confirmed_current_detached" || o.DecisionSHA256 != decisionSHA || o.ResultSHA256 != resultSHA {
			t.Fatal("same original read changed")
		}
		o.Close()
	}
	proof := map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw), "decision_SHA256": decisionSHA, "result_SHA256": resultSHA, "actual_original_cleanup": cleanup, "actual_original_action_detached": true, "original_observer_twice": true, "repeat_dispatch_refused": true, "old_mapping_unchanged": true, "ticket_mutation": false, "native_from_detachment": false, "normal_Core_Root_API": false, "normal_installed_acceptance": false, "full_rollback_or_terminal": false, "full_P0_passed": false}
	b, e := json.MarshalIndent(proof, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(intrusionM502QA)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	if e = intrusionBackendExclusiveWrite(root, "native-detach-result.json", append(b, '\n')); e != nil {
		t.Fatal(e)
	}
}
