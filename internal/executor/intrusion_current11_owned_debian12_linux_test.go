//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"local/panel/internal/core"
)

// This private executable has one explicitly declared PID adapter for the
// isolated daemon, not the host's systemd unit. All other reads/actuations are
// the actual fixed production commands. It is not installed/store acceptance.
func TestOwnedM482Debian12Current11Lifecycle(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M482_NATIVE") != "debian12-original-job" {
		t.Skip("explicit private Debian12 fixture required")
	}
	base := os.Getenv("PANEL_OWNED_M482_BASE")
	if base != "/var/lib/panel-m399-qa/m482-native-service-v8" {
		t.Fatal("wrong private root")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root private fixture required")
	}
	host, _ := os.ReadFile("/etc/hostname")
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if strings.TrimSpace(string(host)) != "lima-panel-cleanup-m399-debian12" || strings.TrimSpace(string(boot)) != "e717af38-2012-4be7-a90b-6031af4418f0" {
		t.Fatal("wrong verified QA machine/boot")
	}
	for _, name := range []string{"net", "pid", "mnt"} {
		original, err := strconv.ParseUint(os.Getenv("PANEL_OWNED_M482_HOST_"+strings.ToUpper(name)), 10, 64)
		info, e := os.Stat("/proc/self/ns/" + name)
		if err != nil || e != nil || original == 0 || info.Sys().(*syscall.Stat_t).Ino == original {
			t.Fatal("host namespace forbidden", name)
		}
	}
	pid := os.Getenv("PANEL_OWNED_M482_F2B_PID")
	start := os.Getenv("PANEL_OWNED_M482_F2B_START")
	if _, err := intrusionFail2banProcess("MainPID=" + pid + "\nActiveState=active\n"); err != nil || !intrusionProcessTicksValid(start) {
		t.Fatal("missing daemon lifetime")
	}
	identity := func() error {
		raw, err := os.ReadFile("/proc/" + pid + "/stat")
		if err != nil {
			return err
		}
		text := string(raw)
		at := strings.LastIndex(text, ") ")
		if at < 0 {
			return errors.New("invalid private PID stat")
		}
		fields := strings.Fields(text[at+2:])
		if len(fields) < 20 || fields[0] == "Z" || fields[19] != start {
			return errors.New("private daemon lifetime changed")
		}
		return nil
	}
	var s *Service
	scalarCalls := 0
	allowed := map[string]bool{"/usr/sbin/sshd -T": true, "/usr/bin/ss -H -ltnp": true, "/usr/sbin/nft -j list table inet f2b-table": true, "/usr/sbin/nft -j list tables": true}
	run := func(ctx context.Context, program string, args ...string) (string, error) {
		if err := identity(); err != nil {
			return "", err
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("unbounded native command")
		}
		if program == "/usr/bin/systemctl" && slices.Equal(args, []string{"show", "fail2ban.service", "--property=MainPID,ActiveState"}) {
			return "MainPID=" + pid + "\nActiveState=active\n", nil
		}
		batch := program == "/usr/bin/python3" && slices.Equal(args, []string{"-I", "-B", "-c", intrusionReadOnlyBatchScript, pid})
		dump := program == "/usr/bin/python3" && slices.Equal(args, []string{"-I", "-B", "-c", intrusionConfigurationDumpScript})
		candidate := program == "/usr/bin/python3" && len(args) == 6 && slices.Equal(args[:5], []string{"-I", "-B", "-c", intrusionConfigurationDumpScript, "--owned-removal-candidate"}) && filepath.Dir(args[5]) == filepath.Join(base, "security", intrusionRemovalCacheName) && intrusionRemovalCopyName.MatchString(filepath.Base(args[5]))
		scalar := false
		if program == "/usr/bin/python3" && len(args) == 10 && args[3] == intrusionScalarMutationScript {
			p, _, err := s.intrusionJournalPending()
			if err != nil {
				return "", err
			}
			id, _ := intrusionOriginalJob(ctx)
			if id != p.ID {
				t.Fatal("actuator not bound to current original job")
			}
			change := intrusionScalarChange{Key: args[5], From: args[7], To: args[8]}
			expected, err := intrusionScalarMutationArgs(p.ProcessBefore, p.ProcessStartBefore, p.BeforePolicy.Action, change)
			scalar = err == nil && slices.Equal(args, expected) && slices.Contains([]string{"maxretry", "findtime", "bantime"}, change.Key)
			if scalar {
				scalarCalls++
			}
		}
		if !allowed[program+" "+strings.Join(args, " ")] && !batch && !dump && !candidate && !scalar {
			t.Fatal("unexpected native command", program)
		}
		return RunCommand(ctx, program, args...)
	}
	s = New(Config{SystemRoot: "/", StateDir: filepath.Join(base, "state"), SecurityDir: filepath.Join(base, "security"), Run: run, RunInput: func(context.Context, []byte, string, ...string) (string, error) {
		t.Fatal("same-port lifecycle cannot write nft through Root")
		return "", errors.New("unexpected nft mutation")
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 270*time.Second)
	defer cancel()
	proof := map[string]any{"passed": false, "pid": pid, "start_ticks": start, "declared_private_unit_PID_adapter": true, "normal_installed_acceptance": false, "operations": []map[string]any{}}
	defer func() {
		if t.Failed() {
			proof["test_failed"] = true
			diagnostic, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			raw, err := RunCommand(diagnostic, "/usr/bin/python3", "-I", "-B", "-c", intrusionReadOnlyBatchScript, pid)
			proof["readonly_batch_diagnostic_error"] = fmt.Sprint(err)
			if err == nil {
				if e := os.WriteFile(filepath.Join(base, "native-readonly-batch-diagnostic.json"), []byte(raw), 0600); e != nil {
					t.Error(e)
				}
			}
		}
		raw, e := json.MarshalIndent(proof, "", "  ")
		if e != nil {
			t.Error(e)
			return
		}
		f, e := os.OpenFile(filepath.Join(base, "native-go-result.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Error(e)
			return
		}
		defer f.Close()
		if _, e = f.Write(append(raw, '\n')); e != nil {
			t.Error(e)
		}
	}()
	before, err := s.readIntrusionMutationRuntime(ctx)
	if err != nil {
		t.Fatal("native BEFORE", err)
	}
	if before.Process != pid || before.ProcessStart != start || !slices.Equal(before.SSHPorts, []int{2882}) || len(before.Bans) != 1 || before.Bans[0].String() != "127.0.0.3" || before.KernelState != "rules_observed" {
		t.Fatal("real baseline not bound")
	}

	for _, op := range []struct {
		action   string
		settings map[string]any
	}{
		{"update", map[string]any{}},
		{"configure", map[string]any{"max_retry": 6, "find_time_minutes": 12, "ban_time_minutes": 11}},
		{"uninstall", map[string]any{}},
	} {
		job := core.ID()
		opCtx, opCancel := context.WithTimeout(ctx, 90*time.Second)
		defer opCancel()
		jobCtx := context.WithValue(opCtx, intrusionJobContextKey{}, job)
		if err := s.applyIntrusionOperation(jobCtx, op.settings, op.action, func(string) {}); err != nil {
			t.Fatal("native "+op.action, err)
		}
		inventory, err := s.intrusionJournalInventoryRead()
		if err != nil {
			t.Fatal(err)
		}
		record, ok := inventory.Records[job]
		if !ok || record.State != "committed" || record.Plan.Format != 2 || record.Plan.JailName != intrusionJailFile {
			t.Fatal("original task not durably committed", op.action)
		}
		counts := scalarCalls
		if err := s.applyIntrusionOperation(jobCtx, op.settings, op.action, func(string) {}); err != nil || scalarCalls != counts {
			t.Fatal("same original replayed", op.action, err)
		}
		live, err := s.readIntrusionMutationRuntime(opCtx)
		if err != nil || live.Process != pid || live.ProcessStart != start || len(live.Bans) != 1 || live.Bans[0].String() != "127.0.0.3" || !slices.Equal(live.Policy.Ports, []int{2882}) {
			t.Fatal("real ban or daemon changed", op.action, err)
		}
		proof["operations"] = append(proof["operations"].([]map[string]any), map[string]any{"action": op.action, "original_id": job, "plan_sha256": record.PlanSHA256, "state": record.State, "settings": live.Settings, "same_daemon": true, "current_ban_retained": true})
	}
	for _, name := range []string{s.intrusionJailPath(intrusionJailFile), s.softwareManifestPath("intrusion-prevention"), filepath.Join(s.Config.SecurityDir, intrusionPolicyName)} {
		if _, err := os.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("owned removal not complete", name, err)
		}
	}
	proof["passed"] = true
	proof["scalar_calls"] = scalarCalls
	proof["no_Root_nft_mutations"] = true
}
