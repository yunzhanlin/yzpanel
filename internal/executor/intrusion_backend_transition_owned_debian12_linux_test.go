//go:build linux

package executor

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// This wire experiment is test-only, never a resident command or API. It does
// not establish a durable migration controller, crash recovery or store support.
//
//go:embed testdata/m486-native-transition-probe.py
var intrusionM486TransitionProbe string

func TestOwnedM486Debian12BackendTransition(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M486_NATIVE") != "debian12-legacy-transition-prototype" {
		t.Skip("explicit private Debian12 backend experiment only")
	}
	base := "/var/lib/panel-m399-qa/m486-native-transition-v1"
	host, hostErr := os.Hostname()
	boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if hostErr != nil || bootErr != nil || host != "lima-panel-cleanup-m399-debian12" || strings.TrimSpace(string(boot)) != "85bf00d0-f2cb-4233-aa9b-4a0438efec02" || os.Geteuid() != 0 || os.Getenv("PANEL_OWNED_M486_BASE") != base {
		t.Fatal("private source identity not verified")
	}
	for _, ns := range []string{"net", "pid", "mnt"} {
		current, err := os.Readlink("/proc/self/ns/" + ns)
		if err != nil || current == os.Getenv("PANEL_OWNED_M486_HOST_"+strings.ToUpper(ns)) || os.Getenv("PANEL_OWNED_M486_HOST_"+strings.ToUpper(ns)) == "" {
			t.Fatal("private namespace not independently bound", ns)
		}
	}
	pid, start := os.Getenv("PANEL_OWNED_M486_F2B_PID"), os.Getenv("PANEL_OWNED_M486_F2B_START")
	if _, err := intrusionFail2banProcess("MainPID=" + pid + "\nActiveState=active\n"); err != nil || !intrusionProcessTicksValid(start) {
		t.Fatal("original private daemon missing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(base, "security"), Run: func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/systemctl" && slices.Equal(args, []string{"show", "fail2ban.service", "--property=MainPID,ActiveState"}) {
			return "MainPID=" + pid + "\nActiveState=active\n", nil
		}
		return RunCommand(ctx, name, args...)
	}})
	beforeCheck := s.intrusionRequirements(ctx)
	if beforeCheck.Code != "legacy-iptables" || beforeCheck.State != "blocked" {
		t.Fatal("real legacy action not detected", beforeCheck)
	}
	path := "/etc/fail2ban/jail.d/panel-sshd.local"
	before, err := os.ReadFile(path)
	if err != nil || string(before) != "[sshd]\nbackend = systemd\nport = 2882\n" {
		t.Fatal("private original factory base differs", err)
	}
	policy := intrusionManagedPolicy{Format: 1, Action: "nftables", Name: "sshd", Table: "f2b-table", Chain: "f2b-chain", IPv4Set: "addr-set-sshd", IPv6Set: "addr6-set-sshd", Ports: []int{2882}, MaxMatches: 5}
	values, err := intrusionStockActionValues(policy, "nft", "<known/chain>")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	proof := map[string]any{"passed": false, "normal_controller_or_installed_acceptance": false, "declared_private_PID_adapter": true, "phases": []string{}, "before_check": beforeCheck}
	phases := []string{}
	for _, phase := range []string{"stage", "transfer", "retire"} {
		if phase == "retire" {
			kernel, err := s.Config.Run(ctx, "/usr/sbin/nft", "-j", "list", "table", "inet", "f2b-table")
			if err != nil || !strings.Contains(kernel, "127.0.0.3") {
				t.Fatal("target protection absent before old retirement", err)
			}
			// The original firewall still protects the actual source at this
			// boundary; inspect the scoped old chain before calling its stop.
			old, err := s.Config.Run(ctx, "/usr/sbin/iptables", "-S", "f2b-sshd")
			if err != nil || !strings.Contains(old, "127.0.0.3") {
				t.Fatal("old protection retired before target", err)
			}
		}
		result, err := s.Config.Run(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionProcessIdentityScript+"\n"+intrusionM486TransitionProbe, pid, start, phase, string(raw))
		if err != nil {
			t.Fatalf("private %s failed: %v", phase, err)
		}
		var out map[string]any
		if json.Unmarshal([]byte(result), &out) != nil || out["passed"] != true || out["same_live_ticket"] != true {
			t.Fatal("private phase not verified", phase)
		}
		if err := os.WriteFile(filepath.Join(base, "transition-"+phase+".json"), []byte(result), 0600); err != nil {
			t.Fatal(err)
		}
		phases = append(phases, phase)
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, current) {
		t.Fatal("private base changed before persistence phase")
	}
	after := []byte("[sshd]\nbackend = systemd\nbanaction = nftables\nport = 2882\n")
	if err := os.WriteFile(path, after, 0644); err != nil {
		t.Fatal(err)
	}
	live, err := s.readIntrusionMutationRuntime(ctx)
	if err != nil || live.Policy.Action != "nftables" || len(live.Bans) != 1 || live.Bans[0].String() != "127.0.0.3" {
		t.Fatal("real target runtime incomplete", err)
	}
	if _, err := s.readIntrusionEffectiveConfiguration(ctx, live, live.Settings); err != nil {
		t.Fatal("persisted target differs from actual daemon", err)
	}
	afterCheck := s.intrusionRequirements(ctx)
	if afterCheck.State != "passed" || afterCheck.Code != "supported-runtime" {
		t.Fatal(afterCheck)
	}
	_, err = s.Config.Run(ctx, "/usr/sbin/iptables", "-S", "f2b-sshd")
	if err == nil {
		t.Fatal("old chain remains after original action stop")
	}
	// Preserve the experiment's result; no public handler consumes this file.
	proof["passed"], proof["phases"], proof["after_check"] = true, phases, afterCheck
	proof["old_chain_absent"], proof["new_base_SHA256"] = true, hardeningJournalDigest(after)
	encoded, err := json.MarshalIndent(proof, "", "  ")
	if err != nil || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal("private proof incomplete", err, ctx.Err())
	}
	if err := os.WriteFile(filepath.Join(base, "native-go-result.json"), append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
