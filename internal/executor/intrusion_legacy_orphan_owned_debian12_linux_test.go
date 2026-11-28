//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net"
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

const intrusionM513NativeQA = "/var/lib/panel-m511-qa/m513-native-orphans-v1"

// Only a new private netns component check with constructed ticket frames.
// Does NOT touch the normal M512 rules, freeze a real daemon, publish a normal
// recovery checkpoint or qualify the current-ticket concurrency boundary.
func TestOwnedM513Debian12OriginalOrphanAndCurrentDuplicateCAS(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M513_NATIVE") != "debian12-private-original-orphan-cas" {
		t.Skip("fixed private original-orphan component")
	}
	host, e := os.Hostname()
	boot, b := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, x := os.Executable()
	if e != nil || b != nil || x != nil || host != "lima-panel-managed-m511-debian12" || string(boot) != intrusionM511ManagerBoot+"\n" || exe != filepath.Join(intrusionM513NativeQA, "executor.test") || os.Geteuid() != 0 {
		t.Fatal("fixed component host/boot/program")
	}
	for _, kind := range []string{"net", "mnt"} {
		n, e := os.Readlink("/proc/self/ns/" + kind)
		if e != nil || n == os.Getenv("PANEL_OWNED_M513_HOST_"+strings.ToUpper(kind)) || os.Getenv("PANEL_OWNED_M513_HOST_"+strings.ToUpper(kind)) == "" {
			t.Fatal("not independent private namespace", kind)
		}
	}
	commands := []map[string]any{}
	run := func(name string, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		out, e := cmd.Output()
		stderr := ""
		if ee, ok := e.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		commands = append(commands, map[string]any{"program": name, "args": args, "stdout": string(out), "stderr": stderr, "error": func() string {
			if e != nil {
				return e.Error()
			}
			return ""
		}()})
		if e != nil {
			intrusionM507Save(t, intrusionM513NativeQA, "command-failure.json", commands)
			t.Fatal(name, args, e, stderr)
		}
		return string(out)
	}
	var initial map[string][]map[string]json.RawMessage
	if json.Unmarshal([]byte(run("/usr/sbin/nft", "-j", "list", "tables")), &initial) != nil {
		t.Fatal("initial directory")
	}
	for _, x := range initial["nftables"] {
		if x["table"] != nil {
			t.Fatal("not initially empty netns")
		}
	}
	owned := [][2]string{}
	t.Cleanup(func() {
		for _, p := range owned {
			cmd := exec.Command("/usr/sbin/nft", "delete", "table", p[0], p[1])
			if b, e := cmd.CombinedOutput(); e != nil {
				t.Error("own table cleanup", p, e, string(b))
			}
		}
		intrusionM507Save(t, intrusionM513NativeQA, "cleanup.json", map[string]any{"all_own_tables_deleted": !t.Failed(), "only_own_initially_absent_tables": owned})
	})
	run("/usr/sbin/ip", "link", "set", "lo", "up")
	for _, ip := range []string{"2001:db8::3/128", "2001:db8::4/128"} {
		run("/usr/sbin/ip", "-6", "addr", "add", ip, "dev", "lo", "nodad")
	}
	families := []struct{ family, program, source, current, reject string }{{"ip", "/usr/sbin/iptables", "127.0.0.3", "127.0.0.4", "icmp-port-unreachable"}, {"ip6", "/usr/sbin/ip6tables", "2001:db8::3", "2001:db8::4", "icmp6-port-unreachable"}}
	for _, f := range families {
		run(f.program, "-w", "-N", "f2b-sshd")
		owned = append(owned, [2]string{f.family, "filter"})
		run(f.program, "-w", "-A", "f2b-sshd", "-j", "RETURN")
		run(f.program, "-w", "-I", "INPUT", "1", "-p", "tcp", "-m", "multiport", "--dports", "2882", "-j", "f2b-sshd")
		run(f.program, "-w", "-I", "f2b-sshd", "1", "-s", f.source, "-j", "REJECT", "--reject-with", f.reject)
	}
	run("/usr/sbin/nft", "add", "table", "inet", "panel_m513_probe")
	owned = append(owned, [2]string{"inet", "panel_m513_probe"})
	run("/usr/sbin/nft", "add", "chain", "inet", "panel_m513_probe", "kept")
	run("/usr/sbin/nft", "add", "rule", "inet", "panel_m513_probe", "kept", "counter", "accept")
	sample := func(label string) intrusionBackendKernelObservation {
		t.Helper()
		k := intrusionBackendKernelObservation{SaveIPv4: []byte(run("/usr/sbin/iptables-save")), SaveIPv6: []byte(run("/usr/sbin/ip6tables-save")), NftRuleset: []byte(run("/usr/sbin/nft", "-j", "list", "ruleset")), NftTables: []byte(run("/usr/sbin/nft", "-j", "list", "tables"))}
		intrusionM507Save(t, intrusionM513NativeQA, label+".json", k)
		return k
	}
	captured, _, current := intrusionOrphanPlanFixture(t)
	original := sample("original")
	original.CurrentTiming = captured.CurrentTiming // explicit constructed labels, no daemon here.
	current.SSHPorts = []int{2882}
	current.Timing.Bans = []string{}
	for _, f := range families {
		for i := 0; i < 2; i++ {
			run(f.program, "-w", "-I", "f2b-sshd", "1", "-s", f.current, "-j", "REJECT", "--reject-with", f.reject)
		}
		for _, line := range captured.CurrentTiming.Bans {
			if strings.HasPrefix(line, f.source+" ") {
				current.Timing.Bans = append(current.Timing.Bans, strings.Replace(line, f.source, f.current, 1))
			}
		}
	}
	before := sample("before")
	model, orphans, e := planIntrusionLegacyOrphanRetirement(original, before, current.SSHPorts, current.Timing, "f2b-table")
	if e != nil || len(orphans.Removals) != 2 || len(model.Removals) != 2 {
		t.Fatal("actual mixed private model", e)
	}
	listeners := []net.Listener{}
	for _, address := range []string{"127.0.0.1:2882", "[::1]:2882"} {
		l, e := net.Listen("tcp", address)
		if e != nil {
			t.Fatal(e)
		}
		listeners = append(listeners, l)
		defer l.Close()
		go func(l net.Listener) {
			for {
				c, e := l.Accept()
				if e != nil {
					return
				}
				c.Close()
			}
		}(l)
	}
	checkTCP := func(orphanBlocked bool) {
		t.Helper()
		for _, f := range families {
			target := "127.0.0.1:2882"
			if f.family == "ip6" {
				target = "[::1]:2882"
			}
			for _, row := range []struct {
				source  string
				blocked bool
			}{{f.source, orphanBlocked}, {f.current, true}} {
				dial := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(row.source)}}
				c, e := dial.Dial("tcp", target)
				if c != nil {
					c.Close()
				}
				if row.blocked != (e != nil) {
					t.Fatal("private TCP expected protection", f.family, row, e)
				}
			}
		}
	}
	checkTCP(true)
	control := core.ID()
	intrusionM507Save(t, intrusionM513NativeQA, "component-control.json", map[string]any{"control": control, "original": original, "current": current, "model": model, "orphans": orphans, "constructed_tickets": true, "normal_recovery_checkpoint": false})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	channel, e := openIntrusionNftCAS()
	if e != nil {
		t.Fatal(e)
	}
	generation, e := channel.generation(ctx)
	if e != nil {
		channel.Close()
		t.Fatal(e)
	}
	bad := *orphans
	bad.Removals = append([]intrusionLegacyOrphanRule{}, orphans.Removals...)
	bad.Removals[1].Handle = 1 << 52
	_, e = channel.deleteLegacyRetirement(ctx, generation, bad, model.Removals)
	if !errors.Is(e, unix.ENOENT) || !channel.retired {
		channel.Close()
		t.Fatal("one absent handle must abort all deletes", e)
	}
	channel.Close()
	afterBad := sample("after-bad-handle")
	m2, p2, e := planIntrusionLegacyOrphanRetirement(original, afterBad, current.SSHPorts, current.Timing, "f2b-table")
	if e != nil || !reflect.DeepEqual(p2, orphans) || !intrusionRejoinModelSame(m2, model) {
		t.Fatal("failed batch changed another rule", e)
	}
	checkTCP(true)
	channel, e = openIntrusionNftCAS()
	if e != nil {
		t.Fatal(e)
	}
	stale, e := channel.generation(ctx)
	if e != nil {
		channel.Close()
		t.Fatal(e)
	}
	run("/usr/sbin/nft", "add", "chain", "inet", "panel_m513_probe", "explicit_change")
	_, e = channel.deleteLegacyRetirement(ctx, stale, *orphans, model.Removals)
	if !errors.Is(e, unix.ERESTART) || !channel.retired {
		channel.Close()
		t.Fatal("old generation accepted", e)
	}
	channel.Close()
	run("/usr/sbin/nft", "delete", "chain", "inet", "panel_m513_probe", "explicit_change")
	beforeCommit := sample("before-commit")
	m3, p3, e := planIntrusionLegacyOrphanRetirement(original, beforeCommit, current.SSHPorts, current.Timing, "f2b-table")
	if e != nil {
		t.Fatal(e)
	}
	channel, e = openIntrusionNftCAS()
	if e != nil {
		t.Fatal(e)
	}
	defer channel.Close()
	generation, e = channel.generation(ctx)
	if e != nil {
		t.Fatal(e)
	}
	intrusionM507Save(t, intrusionM513NativeQA, "component-dispatch.json", map[string]any{"control": control, "generation": generation, "orphans": p3, "duplicates": m3.Removals, "single_batch": true})
	committed, e := channel.deleteLegacyRetirement(ctx, generation, *p3, m3.Removals)
	if e != nil || committed != generation+1 {
		t.Fatal("mixed single batch commit", e)
	}
	after := sample("after-commit")
	bans, e := intrusionRejoinBans(current)
	if e != nil {
		t.Fatal(e)
	}
	v4, e4 := inspectIntrusionLegacySave(after.SaveIPv4, "ip", current.SSHPorts, bans, "active")
	v6, e6 := inspectIntrusionLegacySave(after.SaveIPv6, "ip6", current.SSHPorts, bans, "active")
	identity, ei := intrusionBackendRulesetIdentity(after.NftRuleset, "f2b-table", v4, v6)
	if e4 != nil || e6 != nil || ei != nil || v4.PolicySHA256 != m3.IPv4.PolicySHA256 || v6.PolicySHA256 != m3.IPv6.PolicySHA256 || identity != m3.RulesetSHA256 {
		t.Fatal("postcommit full policy", e4, e6, ei)
	}
	checkTCP(false)
	intrusionM507Save(t, intrusionM513NativeQA, "native-result.json", map[string]any{"passed": true, "control": control, "orphans": p3, "model": m3, "generation": generation, "committed": committed, "orphans_allowed_current_both_families_blocked": true, "bad_handle_whole_batch_rejected": true, "stale_generation_rejected": true, "constructed_ticket_frames_not_real_Fail2ban": true, "normal_current_concurrency_not_qualified": true, "normal_pending_untouched": true, "full_P0_passed": false, "commands": commands})
}
