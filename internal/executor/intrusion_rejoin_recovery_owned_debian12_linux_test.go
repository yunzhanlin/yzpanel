//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"local/panel/internal/core"
)

const intrusionM510RetryQA = "/var/lib/panel-m493-qa/m510-native-rejoin-control-v2"

const intrusionM510QA = "/var/lib/panel-m493-qa/m510-native-rejoin-control-v1"

// Actual daemon, timers, original guard/history, kernel and filesystem flow.
// The private PID adapter has no normal Fail2ban systemd unit; manager metadata
// below is an EXPLICIT TEST FIXTURE and never a normal installation proof.
func TestOwnedM510Debian12RejoinPersistentControl(t *testing.T) {
	s, lock, g, raw, base := intrusionM507Service(t, "PANEL_OWNED_M510_RECOVERY", "private-persistent-rejoin-control")
	if base != intrusionM510QA && base != intrusionM510RetryQA {
		t.Fatal("fixed M510 directory")
	}
	before := intrusionCleanupObservationFiles(t, s)
	ctx := context.Background()
	// The actual production wrapper must fail closed in this private setup;
	// no normal manager identity is invented by the resident implementation.
	if _, e := s.repairIntrusionLegacyRejoined(ctx, lock, g, raw, core.ID()); e == nil {
		t.Fatal("private PID adapter qualified as normal systemd service")
	}
	if _, e := os.Lstat(filepath.Join(s.Config.SecurityDir, intrusionRejoinDirectory)); !os.IsNotExist(e) {
		t.Fatal("failed manager qualification wrote a control", e)
	}
	managerCalls := 0
	invocation := core.ID()
	managerFixture := func(_ context.Context, current intrusionBackendObservation) (intrusionRejoinManagerIdentity, error) {
		managerCalls++
		return intrusionRejoinManagerIdentity{"fail2ban.service", current.Legacy.PID, current.Legacy.ProcessStart, invocation, "/system.slice/fail2ban.service"}, nil
	}
	control := core.ID()
	first, e := s.repairIntrusionLegacyRejoinedUsing(ctx, lock, g, raw, control, managerFixture)
	if e != nil {
		t.Fatal(e)
	}
	if first.Result == nil || first.Checkpoint == nil || first.Dispatch == nil || !first.MutationSentThisCall || !first.Result.NativeCommitConfirmed || first.Checkpoint.Operation != "remove-exact-current-duplicates" || first.OriginalGuardReleased || first.GlobalTerminalWritten || first.Result.OriginalResultState != "partial_unknown" {
		t.Fatal("persistent original-control repair", first.State)
	}
	root, e := s.intrusionRejoinRoot(g, false)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	saved, e := intrusionRejoinInventory(root, "")
	if e != nil {
		t.Fatal(e)
	}
	run, inspect := s.Config.Run, s.Config.Inspect
	calls := 0
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		calls++
		t.Fatal("same-control replayed RPC")
		return "", nil
	}
	s.Config.Inspect = s.Config.Run
	for i := 0; i < 2; i++ {
		oldCalls := managerCalls
		again, e := s.repairIntrusionLegacyRejoinedUsing(ctx, lock, g, raw, control, managerFixture)
		if e != nil || again.Result == nil || again.MutationSentThisCall || managerCalls != oldCalls || calls != 0 || !reflect.DeepEqual(again.Result, first.Result) {
			t.Fatal("same-control read did not preserve original outcome", e)
		}
	}
	s.Config.Run, s.Config.Inspect = run, inspect
	current, e := intrusionRejoinInventory(root, "")
	if e != nil || !reflect.DeepEqual(saved, current) {
		t.Fatal("same control refreshed original bytes/inodes/time", e)
	}
	// A different explicit control can acknowledge CURRENT uniqueness, but
	// cannot fill the old empty detach result or claim another native commit.
	var ack *intrusionRejoinStatus
	if base == intrusionM510QA {
		value, e := s.repairIntrusionLegacyRejoinedUsing(ctx, lock, g, raw, core.ID(), managerFixture)
		if e != nil || value.Result == nil || value.Checkpoint.Operation != "acknowledge-current-unique" || value.MutationSentThisCall || value.Result.NativeCommitConfirmed || value.Result.OriginalResultState != "partial_unknown" {
			t.Fatal("new explicit current-only acknowledgement", e)
		}
		ack = &value
	}
	intrusionM507Save(t, base, "repair-stage-result.json", map[string]any{"passed": true, "repair": first, "same_control_reads": 2, "same_control_RPCs": calls, "normal_Core_Root_API": false, "manager_fields_constructed_test_fixture": true})
	o, e := s.observeIntrusionBackendRejoined(ctx, lock, g, raw)
	if e != nil {
		t.Fatal("original strict rejoined observation still refused", e)
	}
	defer o.Close()
	if o.State != "new_service_legacy_coverage_observed_not_recovery_commit" || o.Original.Result != nil || o.Original.ResultState != "partial_unknown" || o.MutationAuthorized || o.HistoricalDetachConfirmed || o.CurrentKernel.TargetPresent {
		t.Fatal("old history rewritten or old target revived", o.State)
	}
	after := intrusionCleanupObservationFiles(t, s)
	for name, value := range before {
		if after[name] != value {
			t.Fatal("old guard/history metadata changed", name)
		}
	}
	result, _ := json.Marshal(first)
	intrusionM507Save(t, base, "persistent-rejoin-result.json", map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "control": control, "repair": json.RawMessage(result), "acknowledgement": ack, "strict_rejoined": o, "same_control_reads": 2, "same_control_RPCs": calls, "old_security_evidence_bytes_inodes_times_unchanged": true, "original_empty_result_preserved": true, "real_systemd_manager_qualified": false, "manager_fields_constructed_test_fixture": true, "normal_default_manager_failed_closed": true, "actual_Fail2ban_and_original_control_flow": true, "normal_Core_Root_API": false, "global_terminal_written": false, "full_P0_passed": false})
}
