//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionM509KernelQA = "/var/lib/panel-m493-qa/m509-native-rule-cas-v1"
const intrusionM509KernelRetryQA = "/var/lib/panel-m493-qa/m509-native-rule-cas-v2"

// Test-only, one explicitly opted-in new private network namespace. These are
// kernel/transport component checks, not a daemon, actual BanTicket or normal
// original-job recovery/controller/installation qualification.
func TestOwnedM509Debian12LegacyDuplicateRuleCAS(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M509_KERNEL") != "debian12-private-rule-cas" {
		t.Skip("fixed private kernel component")
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	program, pe := os.Executable()
	host, he := os.Hostname()
	if e != nil || pe != nil || he != nil || os.Geteuid() != 0 || host != "lima-panel-backend-m493-debian12" || string(boot) != "3ae4fe33-de61-4a02-8021-b042a1a88257\n" || program != filepath.Join(intrusionM509KernelQA, "executor.test") && program != filepath.Join(intrusionM509KernelRetryQA, "executor.test") {
		t.Fatal("fixed private machine/program/boot")
	}
	for _, name := range []string{"net", "mnt"} {
		ns, err := os.Readlink("/proc/self/ns/" + name)
		old := os.Getenv("PANEL_OWNED_M509_HOST_" + strings.ToUpper(name))
		if err != nil || old == "" || ns == old {
			t.Fatal("not the new private namespace", name)
		}
	}
	base := filepath.Dir(program)
	nft := "/var/lib/panel-m493-qa/dependencies-v1/root/usr/sbin/nft"
	lib := "/var/lib/panel-m493-qa/dependencies-v1/root/usr/lib/x86_64-linux-gnu"
	commands := []map[string]any{}
	run := func(name string, args ...string) string {
		t.Helper()
		ctx, done := context.WithTimeout(context.Background(), 8*time.Second)
		defer done()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+lib)
		raw, err := cmd.Output()
		stderr := ""
		if fail, ok := err.(*exec.ExitError); ok {
			stderr = string(fail.Stderr)
		}
		commands = append(commands, map[string]any{"name": name, "args": args, "stdout": string(raw), "stderr": stderr, "error": func() string {
			if err != nil {
				return err.Error()
			}
			return ""
		}()})
		if err != nil {
			intrusionM507Save(t, base, "probe-command-failure.json", commands)
			t.Fatal(name, args, err, stderr)
		}
		return string(raw)
	}
	initial := run(nft, "-j", "list", "tables")
	var empty map[string][]map[string]json.RawMessage
	if json.Unmarshal([]byte(initial), &empty) != nil {
		t.Fatal("initial directory")
	}
	for _, item := range empty["nftables"] {
		if item["table"] != nil {
			t.Fatal("private netns was not initially empty")
		}
	}
	// All tables below are created ONLY in this initially empty namespace.
	// No global flush or removal of a pre-existing table is used for cleanup.
	t.Cleanup(func() {
		for _, pair := range [][2]string{{"ip", "filter"}, {"ip6", "filter"}, {"inet", "panel_m509_probe"}} {
			cmd := exec.Command(nft, "delete", "table", pair[0], pair[1])
			cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+lib)
			if raw, err := cmd.CombinedOutput(); err != nil {
				t.Error("own table cleanup", pair, err, string(raw))
			}
		}
	})
	run("/usr/sbin/ip", "link", "set", "lo", "up")
	run("/usr/sbin/ip", "-6", "addr", "add", "2001:db8::3/128", "dev", "lo", "nodad")
	for _, family := range []struct{ program, address, reject string }{{"/usr/sbin/iptables", "127.0.0.3", "icmp-port-unreachable"}, {"/usr/sbin/ip6tables", "2001:db8::3", "icmp6-port-unreachable"}} {
		run(family.program, "-w", "-N", "f2b-sshd")
		run(family.program, "-w", "-A", "f2b-sshd", "-j", "RETURN")
		run(family.program, "-w", "-I", "INPUT", "1", "-p", "tcp", "-m", "multiport", "--dports", "2882", "-j", "f2b-sshd")
		for i := 0; i < 2; i++ {
			run(family.program, "-w", "-I", "f2b-sshd", "1", "-s", family.address, "-j", "REJECT", "--reject-with", family.reject)
		}
	}
	run(nft, "add", "table", "inet", "panel_m509_probe")
	run(nft, "add", "chain", "inet", "panel_m509_probe", "foreign_to_repair")
	run(nft, "add", "rule", "inet", "panel_m509_probe", "foreign_to_repair", "counter", "accept")
	listeners := []net.Listener{}
	for _, address := range []string{"127.0.0.1:2882", "[::1]:2882"} {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, listener)
		defer listener.Close()
		go func(l net.Listener) {
			for {
				c, e := l.Accept()
				if e != nil {
					return
				}
				c.Close()
			}
		}(listener)
	}
	checkTCP := func() {
		t.Helper()
		for _, row := range []struct {
			source, target string
			blocked        bool
		}{{"127.0.0.3", "127.0.0.1:2882", true}, {"127.0.0.2", "127.0.0.1:2882", false}, {"2001:db8::3", "[::1]:2882", true}, {"::1", "[::1]:2882", false}} {
			dial := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(row.source)}}
			c, err := dial.Dial("tcp", row.target)
			if c != nil {
				c.Close()
			}
			if row.blocked != (err != nil) {
				t.Fatal("actual private TCP coverage", row, err)
			}
		}
	}
	_, wire := intrusionRejoinPlanFixture(t) // CONSTRUCTED ticket labels only.
	sample := func(label string) intrusionBackendKernelObservation {
		t.Helper()
		k := intrusionBackendKernelObservation{SaveIPv4: []byte(run("/usr/sbin/iptables-save")), SaveIPv6: []byte(run("/usr/sbin/ip6tables-save")), NftRuleset: []byte(run(nft, "-j", "list", "ruleset")), NftTables: []byte(run(nft, "-j", "list", "tables"))}
		intrusionM507Save(t, base, label+".json", k)
		return k
	}
	before := sample("before")
	p, e := planIntrusionLegacyDuplicateRepair(before, []int{2882}, wire, "f2b-table")
	if e != nil || len(p.Removals) != 2 {
		t.Fatal("actual kernel duplicate plan", e)
	}
	// Explicit private component control is persisted before each scenario;
	// this is NOT the original-product-job recovery checkpoint still required.
	control := core.ID()
	intrusionM507Save(t, base, "private-probe-control.json", map[string]any{"control": control, "model": p, "constructed_tickets_not_daemon": true, "normal_original_job_checkpoint": false})
	checkTCP()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	channel, err := openIntrusionNftCAS()
	if err != nil {
		t.Fatal(err)
	}
	generation, err := channel.generation(ctx)
	if err != nil {
		channel.Close()
		t.Fatal(err)
	}
	bad := append([]intrusionLegacyRuleRemoval{}, p.Removals...)
	bad[1].Handle = 1 << 52
	_, err = channel.deleteLegacyRules(ctx, generation, bad)
	if !errors.Is(err, unix.ENOENT) || !channel.retired {
		channel.Close()
		t.Fatal("unknown handle did not abort whole batch", err)
	}
	channel.Close()
	afterBad := sample("after-bad-handle")
	badPlan, err := planIntrusionLegacyDuplicateRepair(afterBad, []int{2882}, wire, "f2b-table")
	if err != nil || !reflect.DeepEqual(badPlan.Removals, p.Removals) || badPlan.RulesetSHA256 != p.RulesetSHA256 {
		t.Fatal("failed batch changed another rule", err)
	}
	channel, err = openIntrusionNftCAS()
	if err != nil {
		t.Fatal(err)
	}
	stale, err := channel.generation(ctx)
	if err != nil {
		channel.Close()
		t.Fatal(err)
	}
	run(nft, "add", "chain", "inet", "panel_m509_probe", "explicit_later_change")
	_, err = channel.deleteLegacyRules(ctx, stale, p.Removals)
	if !errors.Is(err, unix.ERESTART) || !channel.retired {
		channel.Close()
		t.Fatal("stale generation did not refuse", err)
	}
	channel.Close()
	current := sample("before-commit")
	currentPlan, err := planIntrusionLegacyDuplicateRepair(current, []int{2882}, wire, "f2b-table")
	if err != nil {
		t.Fatal(err)
	}
	channel, err = openIntrusionNftCAS()
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	generation, err = channel.generation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	intrusionM507Save(t, base, "private-probe-dispatch.json", map[string]any{"control": control, "generation": generation, "removals": currentPlan.Removals, "one_mutation_batch": true})
	committed, err := channel.deleteLegacyRules(ctx, generation, currentPlan.Removals)
	if err != nil || committed != generation+1 {
		t.Fatal("original actual batch", err)
	}
	after := sample("after-commit")
	timing, _ := json.Marshal(wire)
	rows, _ := intrusionLiveBansDecode(timing, wire.PID, wire.ProcessStart)
	bans := []netip.Addr{}
	for _, row := range rows {
		bans = append(bans, row.Address)
	}
	v4, e4 := inspectIntrusionLegacySave(after.SaveIPv4, "ip", []int{2882}, bans, "active")
	v6, e6 := inspectIntrusionLegacySave(after.SaveIPv6, "ip6", []int{2882}, bans, "active")
	identity, ei := intrusionBackendRulesetIdentity(after.NftRuleset, "f2b-table", v4, v6)
	if e4 != nil || e6 != nil || ei != nil || v4.PolicySHA256 != currentPlan.IPv4.PolicySHA256 || v6.PolicySHA256 != currentPlan.IPv6.PolicySHA256 || identity != currentPlan.RulesetSHA256 {
		t.Fatal("strict post-CAS complete policy", e4, e6, ei)
	}
	checkTCP()
	for _, row := range []struct{ program, address, reject string }{{"/usr/sbin/iptables", "127.0.0.3", "icmp-port-unreachable"}, {"/usr/sbin/ip6tables", "2001:db8::3", "icmp6-port-unreachable"}} {
		run(row.program, "-w", "-D", "f2b-sshd", "-s", row.address, "-j", "REJECT", "--reject-with", row.reject)
	}
	for _, row := range []struct{ source, target string }{{"127.0.0.3", "127.0.0.1:2882"}, {"2001:db8::3", "[::1]:2882"}} {
		dial := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(row.source)}}
		c, err := dial.Dial("tcp", row.target)
		if err != nil {
			t.Fatal("one explicit unban left a stale blocker", err)
		}
		c.Close()
	}
	intrusionM507Save(t, base, "probe-commands.json", commands)
	intrusionM507Save(t, base, "native-rule-result.json", map[string]any{"passed": true, "constructed_tickets_no_Fail2ban_no_SSH": true, "normal_original_job_checkpoint": false, "normal_Core_Root_API": false, "single_batch_kept_old_handles": true, "unknown_handle_whole_batch_aborted": true, "stale_generation_refused": true, "both_TCP_families_blocked_before_and_after": true, "allowed_TCP_unaffected": true, "one_unban_each_removed_final_block": true, "generation": generation, "committed_generation": committed, "removals": currentPlan.Removals, "full_P0_passed": false})
}
