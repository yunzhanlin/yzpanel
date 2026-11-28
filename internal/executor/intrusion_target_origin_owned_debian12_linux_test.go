//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const intrusionM499QA = "/var/lib/panel-m493-qa/m499-native-target-origin-v2"

func TestOwnedM499Debian12OriginProducer(t *testing.T) {
	intrusionOwnedInFlightProducer(t, intrusionM499QA)
}

func TestOwnedM499Debian12OriginalTargetOwnership(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M499_READ") != "private-current-recovery-boundary" {
		t.Skip("fixed private current boundary only")
	}
	if err := intrusionM497Machine(); err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"pid", "mnt", "net"} {
		actual, err := os.Readlink("/proc/self/ns/" + ns)
		old := os.Getenv("PANEL_OWNED_M497_HOST_" + strings.ToUpper(ns))
		if err != nil || old == "" || actual == old {
			t.Fatal("private namespace", ns)
		}
	}
	program, err := os.Executable()
	if err != nil || program != filepath.Join(intrusionM499QA, "executor.test") {
		t.Fatal("fixed private program", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pid := os.Getenv("PANEL_OWNED_M497_F2B_PID")
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM499QA, "security")})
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
	g, raw, err := s.intrusionBackendGuardPending()
	if err != nil {
		t.Fatal(err)
	}
	boundary, err := s.readIntrusionBackendRecoveryBoundary(ctx, lock, g, raw)
	if err != nil {
		t.Fatal("actual current recovery boundary", err)
	}
	defer boundary.Close()
	if boundary.Phase.Phase != "staged" || len(boundary.Phase.Live.Timing.Bans) != 2 || len(boundary.Phase.Kernel.TargetBans) != 1 || boundary.Phase.Kernel.TargetBans[0].String() != "127.0.0.3" || boundary.Receipt.State != "needs_attention" {
		t.Fatal("actual phase not partial original")
	}
	path := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "dispatch.lock")
	probe, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	if unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB) == nil {
		t.Fatal("boundary lost original EX")
	}
	if boundary.Origin == nil || boundary.Origin.TableHandle == 0 || !intrusionBackendDigestValid(boundary.Origin.CreateSHA256) || !intrusionBackendDigestValid(boundary.Origin.OriginSHA256) || !intrusionBackendDigestValid(boundary.Origin.ReadySHA256) {
		t.Fatal("original actual creation/ready identities missing")
	}
	origin := *boundary.Origin
	image := bytes.Clone(boundary.Phase.Kernel.targetImage)
	// QA ONLY: replace our private target with a same-policy administrator
	// replacement. This fixed compiled test entry never enters product CLI.
	// Legacy dual-family protection and original tickets remain present.
	boundary.Close()
	var original map[string][]map[string]json.RawMessage
	if err = json.Unmarshal(image, &original); err != nil {
		t.Fatal(err)
	}
	commands := []any{map[string]any{"delete": map[string]any{"table": map[string]any{"family": "inet", "name": "f2b-table"}}}}
	for _, obj := range original["nftables"] {
		for kind, rawObject := range obj {
			if kind == "metainfo" {
				continue
			}
			if kind != "table" && kind != "chain" && kind != "set" && kind != "rule" {
				t.Fatal("unknown private QA target")
			}
			var row map[string]any
			if err = json.Unmarshal(rawObject, &row); err != nil {
				t.Fatal(err)
			}
			delete(row, "handle")
			commands = append(commands, map[string]any{"add": map[string]any{kind: row}})
		}
	}
	batch, err := json.Marshal(map[string]any{"nftables": commands})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "-f", "/dev/stdin")
	cmd.Stdin = bytes.NewReader(batch)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal("private same-policy replacement", err, string(out))
	}
	current, err := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", "table", "inet", "f2b-table").Output()
	if err != nil {
		t.Fatal(err)
	}
	newHandle, err := intrusionTargetTableHandle(current, intrusionManagedPolicy{Table: "f2b-table"})
	if err != nil || newHandle == origin.TableHandle || newHandle == 0 {
		t.Fatal("replacement did not get a distinct native table identity", err)
	}
	_, refusal := s.readIntrusionBackendRecoveryBoundary(ctx, lock, g, raw)
	if refusal == nil || !strings.Contains(refusal.Error(), "原尝试目标表已被替换") {
		t.Fatal("same-policy replacement not rejected by original ownership", refusal)
	}
	stopOut, stopErr := exec.CommandContext(ctx, "/usr/bin/fail2ban-client", "set", "sshd", "action", "nftables", "stop").CombinedOutput()
	if stopErr == nil || !bytes.Contains(stopOut, []byte("original target table replaced or absent")) {
		t.Fatal("actual action stop did not refuse replaced native table", stopErr, string(stopOut))
	}
	after, err := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", "table", "inet", "f2b-table").Output()
	if err != nil || !bytes.Equal(current, after) {
		t.Fatal("private replacement changed during refused stop", err)
	}
	proof := map[string]any{"origin": origin, "replacement_table_handle": newHandle, "private_replacement_image_SHA256": hardeningJournalDigest(current), "same_policy_replacement_rejected": true, "replaced_table_unchanged_after_native_stop_refusal": true, "stop_response": string(stopOut), "read_only_before_explicit_private_QA_replacement": true, "passed": true, "job": g.ID, "attempt": g.Attempt, "guard_SHA256": boundary.GuardSHA256, "arm_SHA256": boundary.ArmSHA256, "fence_SHA256": boundary.FenceSHA256, "observation_SHA256": boundary.ObservationSHA256, "receipt_SHA256": boundary.ReceiptSHA256, "current_bans": boundary.Phase.Live.Timing.Bans, "current_target_bans": boundary.Phase.Kernel.TargetBans, "phase": boundary.Phase.Phase, "old_current_coverage": true, "original_lease_EX_held": true, "read_only": false, "recovery_or_rollback_executed": false, "normal_Core_Root_API": false, "normal_installed_acceptance": false, "full_P0_passed": false}
	data, err := json.MarshalIndent(proof, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(intrusionM499QA)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err = intrusionBackendExclusiveWrite(root, "native-target-origin-result.json", append(data, '\n')); err != nil {
		t.Fatal(err)
	}
}
