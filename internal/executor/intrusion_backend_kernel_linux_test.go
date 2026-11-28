//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func intrusionBackendKernelFixture(t *testing.T) (*Service, *os.File, intrusionBackendPlan, []byte, map[string]int) {
	t.Helper()
	s, p := intrusionBackendFixture(t)
	lock, err := s.intrusionMutationLock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lock.Close() })
	raw, err := s.intrusionBackendPlanStore(lock, p)
	if err != nil {
		t.Fatal(err)
	}
	boot := s.systemPath("/proc/sys/kernel/random/boot_id")
	if err = os.MkdirAll(filepath.Dir(boot), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(boot, []byte(p.BootID+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := map[string]int{}
	legacy, _ := json.Marshal(p.Observation.Legacy)
	meta, _ := json.Marshal(p.Observation.FilterMetadata)
	timing := p.Observation.Timing
	timing.Bans = []string{"127.0.0.3 \t2026-11-05 06:00:00 + 600 = 2026-11-05 06:10:00", "2001:db8::3 \t2026-11-05 06:00:00 + 600 = 2026-11-05 06:10:00"}
	timingRaw, _ := json.Marshal(timing)
	s.Config.Run = func(_ context.Context, name string, args ...string) (string, error) {
		calls[name+" "+strings.Join(args, " ")]++
		switch name {
		case "/usr/bin/systemctl":
			return "MainPID=" + p.Observation.Legacy.PID + "\nActiveState=active\n", nil
		case "/usr/sbin/sshd":
			return "port 2882\n", nil
		case "/usr/bin/ss":
			return "LISTEN 0 128 127.0.0.1:2882 0.0.0.0:* users:((\"sshd\",pid=99,fd=3))\n", nil
		case "/usr/bin/python3":
			if !slices.Equal(args, []string{"-I", "-B", "-c", intrusionConfigurationDumpScript}) {
				t.Fatal("unexpected fixed dump")
			}
			return string(p.Observation.EffectiveDump), nil
		case "/usr/bin/fail2ban-client":
			if len(args) != 3 || args[0] != "get" || args[1] != "sshd" {
				t.Fatal("mutator or unknown CLI", args)
			}
			switch args[2] {
			case "process-start":
				return p.Observation.Legacy.ProcessStart + "\n", nil
			case "maxretry", "maxmatches":
				return "5\n", nil
			case "findtime", "bantime":
				return "600\n", nil
			case "journalmatch":
				return "Current match filter:\n" + p.Observation.JournalMatch + "\n", nil
			case "filter-metadata":
				return string(meta), nil
			}
		}
		t.Fatal("unexpected command", name, args)
		return "", nil
	}
	ruleset := intrusionLegacyRulesetFixture(t)
	s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
		key := name + " " + strings.Join(args, " ")
		calls[key]++
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 8*time.Second {
			t.Fatal("unbounded inspector")
		}
		if name == "/usr/bin/python3" {
			if len(args) != 6 || args[3] != intrusionReadOnlyBatchScript || args[4] != p.Observation.Legacy.PID {
				t.Fatal("unknown fixed peer read")
			}
			switch args[5] {
			case "legacy-action":
				return string(legacy), nil
			case "ban-timing":
				return string(timingRaw), nil
			}
			t.Fatal("unknown mode")
		}
		if name == "/usr/sbin/iptables-save" {
			if slices.Equal(args, []string{"-V"}) {
				return "iptables-save v1.8.9 (nf_tables)\n", nil
			}
			if len(args) == 0 {
				return string(intrusionLegacySave4), nil
			}
		}
		if name == "/usr/sbin/ip6tables-save" {
			if slices.Equal(args, []string{"-V"}) {
				return "ip6tables-save v1.8.9 (nf_tables)\n", nil
			}
			if len(args) == 0 {
				return string(intrusionLegacySave6), nil
			}
		}
		if name == "/usr/sbin/nft" {
			if slices.Equal(args, []string{"-j", "list", "tables"}) {
				return `{"nftables":[{"metainfo":{}},{"table":{"family":"ip","name":"filter","handle":1}},{"table":{"family":"ip6","name":"filter","handle":1}}]}`, nil
			}
			if slices.Equal(args, []string{"-j", "list", "ruleset"}) {
				return string(ruleset), nil
			}
		}
		t.Fatal("unexpected or writable inspection", name, args)
		return "", nil
	}
	return s, lock, p, raw, calls
}

func TestIntrusionBackendKernelUsesCurrentBansAndNoHistoricalReplay(t *testing.T) {
	s, lock, p, raw, calls := intrusionBackendKernelFixture(t)
	if len(p.Observation.Timing.Bans) != 0 {
		t.Fatal("fixture must distinguish historical empty from current bans")
	}
	got, err := s.readIntrusionBackendKernel(context.Background(), lock, p, raw)
	if err != nil || len(got.CurrentTiming.Bans) != 2 || !got.IPv4.ChainPresent || !got.IPv6.ChainPresent || got.RulesetSHA256 == "" {
		t.Fatal("current complete kernel observation failed", err)
	}
	for _, program := range []string{"/usr/sbin/iptables-save", "/usr/sbin/ip6tables-save"} {
		if calls[program+" "] != 2 || calls[program+" -V"] != 2 {
			t.Fatal("missing or repeated sampling", calls)
		}
	}
	_, again, err := s.intrusionBackendPlanRead(p.ID)
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal("immutable prepared history updated", err)
	}
}

func TestIntrusionBackendKernelRejectsDriftFailuresAndForeignOriginal(t *testing.T) {
	for _, kind := range []string{"second-policy", "target-collision", "failed-ip6", "timing-drift", "foreign-original", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, p, raw, calls := intrusionBackendKernelFixture(t)
			inspect := s.Config.Inspect
			counter := 0
			s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
				if kind == "failed-ip6" && name == "/usr/sbin/ip6tables-save" && len(args) == 0 {
					counter++
					return "private partial stdout", errors.New("private raw failure")
				}
				text, err := inspect(ctx, name, args...)
				if err != nil {
					return text, err
				}
				if name == "/usr/sbin/nft" && slices.Equal(args, []string{"-j", "list", "ruleset"}) {
					counter++
					if kind == "second-policy" && counter == 2 {
						text = strings.Replace(text, `"name":"filter"`, `"name":"filter","comment":"admin changed"`, 1)
					}
				}
				if kind == "target-collision" && name == "/usr/sbin/nft" && slices.Equal(args, []string{"-j", "list", "tables"}) {
					return `{"nftables":[{"table":{"family":"inet","name":"f2b-table","handle":8}}]}`, nil
				}
				if kind == "timing-drift" && name == "/usr/bin/python3" && len(args) == 6 && args[5] == "ban-timing" {
					counter++
					if counter > 1 {
						text = strings.Replace(text, "06:10:00", "06:10:01", 1)
					}
				}
				return text, nil
			}
			ctx := context.Background()
			if kind == "cancelled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			request := raw
			if kind == "foreign-original" {
				request = append(bytes.Clone(raw), ' ')
			}
			if _, err := s.readIntrusionBackendKernel(ctx, lock, p, request); err == nil || strings.Contains(err.Error(), "private raw") {
				t.Fatal("unknown accepted or leaked", err)
			}
			if kind == "failed-ip6" && counter != 1 {
				t.Fatal("failed observation retried", counter)
			}
			if (kind == "cancelled" || kind == "foreign-original") && len(calls) != 0 {
				t.Fatal("unauthorized/cancelled observation ran external command")
			}
			_, again, err := s.intrusionBackendPlanRead(p.ID)
			if err != nil || !bytes.Equal(raw, again) {
				t.Fatal("failure rewrote original observation", err)
			}
		})
	}
}

func TestOwnedM488Debian12KernelQualification(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M488_KERNEL") != "debian12-private-two-family-kernel" {
		t.Skip("explicit owned private Debian12 kernel qualification only")
	}
	base := "/var/lib/panel-m399-qa/m488-native-kernel-v2"
	host, err := os.Hostname()
	boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || bootErr != nil || host != "lima-panel-cleanup-m399-debian12" || strings.TrimSpace(string(boot)) != "85bf00d0-f2cb-4233-aa9b-4a0438efec02" || os.Geteuid() != 0 || os.Getenv("PANEL_OWNED_M486_BASE") != base {
		t.Fatal("owned original machine not bound")
	}
	for _, ns := range []string{"net", "pid", "mnt"} {
		current, e := os.Readlink("/proc/self/ns/" + ns)
		if e != nil || current == os.Getenv("PANEL_OWNED_M486_HOST_"+strings.ToUpper(ns)) || os.Getenv("PANEL_OWNED_M486_HOST_"+strings.ToUpper(ns)) == "" {
			t.Fatal("private namespaces not bound")
		}
	}
	pid := os.Getenv("PANEL_OWNED_M486_F2B_PID")
	phase := os.Getenv("PANEL_OWNED_M488_PHASE")
	if phase != "cold" && phase != "warm" {
		t.Fatal("private read phase not bound")
	}
	job := core.ID()
	if phase == "warm" {
		old, e := os.ReadFile(filepath.Join(base, "internal-original-id.txt"))
		if e != nil || !core.ValidID(string(old)) {
			t.Fatal("cold original ID missing")
		}
		job = string(old)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(base, "security"), StateDir: filepath.Join(base, "state"), SitesDir: filepath.Join(base, "sites"), ConfDir: filepath.Join(base, "conf")})
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/systemctl" && strings.Join(args, " ") == "show fail2ban.service --property=MainPID,ActiveState" {
			return "MainPID=" + pid + "\nActiveState=active\n", nil
		}
		if name != "/usr/sbin/sshd" && name != "/usr/bin/ss" && name != "/usr/bin/python3" {
			t.Fatal("unexpected preparation command", name)
		}
		return run(ctx, name, args...)
	}
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), intrusionJobContextKey{}, job), 85*time.Second)
	defer cancel()
	lock, err := s.intrusionMutationLockContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	plan, raw, err := s.prepareIntrusionBackendPlan(ctx, lock)
	if err != nil {
		t.Fatal("actual preparation failed", err)
	}
	inspect := s.Config.Inspect
	fullReads := 0
	inject := false
	created := false
	capturePrefix := phase + "-normal"
	s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
		text, err := inspect(ctx, name, args...)
		if err == nil && name == "/usr/sbin/nft" && slices.Equal(args, []string{"-j", "list", "ruleset"}) {
			fullReads++
			prefix := capturePrefix
			path := filepath.Join(base, prefix+"-ruleset-"+strings.Repeat("x", fullReads)+".json")
			if e := os.WriteFile(path, []byte(text), 0600); e != nil {
				t.Fatal(e)
			}
			if inject && fullReads == 1 {
				if _, e := RunCommand(ctx, "/usr/sbin/nft", "add", "table", "inet", "panel_m488_probe"); e != nil {
					t.Fatal("own private drift probe not created", e)
				}
				created = true
			}
		}
		return text, err
	}
	first, err := s.readIntrusionBackendKernel(ctx, lock, plan, raw)
	if phase == "cold" {
		if err != nil || len(plan.Observation.Timing.Bans) != 0 || len(first.CurrentTiming.Bans) != 0 || first.IPv4.State != "deferred" || first.IPv6.State != "deferred" {
			t.Fatal("known empty original admission failed", err)
		}
		f, e := os.OpenFile(filepath.Join(base, "internal-original-id.txt"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			t.Fatal(e)
		}
		_, e = f.WriteString(job)
		closeErr := f.Close()
		if e != nil || closeErr != nil {
			t.Fatal(e, closeErr)
		}
		proof := map[string]any{"passed": true, "original_internal_job": job, "plan_SHA256": hardeningJournalDigest(raw), "historical_bans": 0, "current_bans": 0, "known_empty_both_families": true, "declared_private_systemctl_PID_adapter": true, "normal_installed_acceptance": false}
		encoded, _ := json.MarshalIndent(proof, "", "  ")
		if e = os.WriteFile(filepath.Join(base, "native-go-cold-result.json"), append(encoded, '\n'), 0600); e != nil {
			t.Fatal(e)
		}
		return
	}
	if err != nil || !first.IPv4.ChainPresent || !first.IPv6.ChainPresent || len(first.CurrentTiming.Bans) != 2 {
		t.Fatal("actual complete two-family kernel check failed", err)
	}
	fullReads = 0
	inject = true
	capturePrefix = "warm-drift"
	_, driftErr := s.readIntrusionBackendKernel(ctx, lock, plan, raw)
	if created {
		if _, e := RunCommand(ctx, "/usr/sbin/nft", "delete", "table", "inet", "panel_m488_probe"); e != nil {
			t.Fatal("own private probe cleanup failed", e)
		}
		created = false
	}
	if driftErr == nil {
		t.Fatal("actual concurrent nft change was accepted")
	}
	inject = false
	fullReads = 0
	capturePrefix = "warm-final"
	final, err := s.readIntrusionBackendKernel(ctx, lock, plan, raw)
	if err != nil || final.RulesetSHA256 != first.RulesetSHA256 {
		t.Fatal("original protection did not remain after own probe removal", err)
	}
	_, again, err := s.intrusionBackendPlanRead(plan.ID)
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatal("kernel read altered original preparation", err)
	}
	proof := map[string]any{"passed": true, "original_internal_job": plan.ID, "plan_SHA256": hardeningJournalDigest(raw), "historical_bans": len(plan.Observation.Timing.Bans), "current_bans": len(first.CurrentTiming.Bans), "IPv4_real_SSH_failures": true, "IPv6_explicit_QA_probe_not_SSH": true, "actual_two_family_coverage": true, "actual_concurrent_nft_change_rejected": true, "own_probe_removed": true, "original_ruleset_SHA256": first.RulesetSHA256, "final_ruleset_SHA256": final.RulesetSHA256, "plan_unchanged": true, "declared_private_systemctl_PID_adapter": true, "mutation_or_recovery_guard": false, "normal_installed_acceptance": false}
	encoded, _ := json.MarshalIndent(proof, "", "  ")
	if err = os.WriteFile(filepath.Join(base, "native-go-result.json"), append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
