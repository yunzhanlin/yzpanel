//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionM524QA = "/var/lib/panel-m511-qa/m524-native-v3"

func TestOwnedM524StartupProtectionNativeProtocol(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M524_PROTOCOL") != "debian12-private-netns-absolute-ticket-end" {
		t.Skip("fixed owned isolated network protocol QA")
	}
	host, _ := os.Hostname()
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, _ := os.Executable()
	machine, _ := os.ReadFile("/etc/machine-id")
	if e != nil || host != "lima-panel-managed-m511-debian12" || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" || exe != intrusionM524QA+"/executor.test" || os.Geteuid() != 0 || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" {
		t.Fatal("fixed owned machine/boot/executable")
	}
	raw, e := os.ReadFile(intrusionM524QA + "/input.json")
	if e != nil {
		t.Fatal(e)
	}
	var input struct {
		HostNetNS uint64 `json:"host_netns"`
	}
	if json.Unmarshal(raw, &input) != nil || input.HostNetNS == 0 || intrusionTargetNetNS() == input.HostNetNS || intrusionTargetNetNS() == 0 {
		t.Fatal("actual private network namespace required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	q, err := os.OpenRoot(intrusionM524QA)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	save := func(name string, v any) {
		b, e := intrusionBackendGuardEncode(v)
		if e != nil {
			t.Fatal(e)
		}
		if e = intrusionBackendExclusiveWrite(q, name, b); e != nil {
			t.Fatal(e)
		}
	}
	read := func(args ...string) []byte {
		c := exec.CommandContext(ctx, "/usr/sbin/nft", args...)
		b, e := c.CombinedOutput()
		if e != nil {
			t.Fatal(e, string(b))
		}
		return b
	}
	before := read("-j", "list", "ruleset")
	if e = intrusionBackendExclusiveWrite(q, "before-nft.json", before); e != nil {
		t.Fatal(e)
	}
	var empty map[string][]map[string]any
	if json.Unmarshal(before, &empty) != nil {
		t.Fatal("empty namespace unavailable")
	}
	for _, o := range empty["nftables"] {
		if len(o) != 1 || o["metainfo"] == nil {
			t.Fatal("unowned initial policy")
		}
	}
	listen := func(network, address string) net.Listener {
		l, e := net.Listen(network, address)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, e := l.Accept()
				if e != nil {
					return
				}
				c.Close()
			}
		}()
		return l
	}
	listen("tcp4", "127.0.0.1:2882")
	listen("tcp4", "127.0.0.1:2222")
	listen("tcp6", "[::1]:2882")
	type sample struct {
		Source    string  `json:"source"`
		Port      int     `json:"port"`
		At        float64 `json:"at"`
		Connected bool    `json:"connected"`
		Error     string  `json:"error"`
	}
	probe := func(source string, port int) sample {
		network, dest := "tcp4", "127.0.0.1"
		if strings.Contains(source, ":") {
			network, dest = "tcp6", "::1"
		}
		d := net.Dialer{Timeout: 100 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
		now := time.Now()
		c, e := d.DialContext(ctx, network, net.JoinHostPort(dest, fmt.Sprint(port)))
		s := sample{source, port, float64(now.UnixNano()) / 1e9, e == nil, ""}
		if c != nil {
			c.Close()
		}
		if e != nil {
			s.Error = e.Error()
		}
		return s
	}
	for _, source := range []string{"127.0.0.92", "127.0.0.93", "127.0.0.94", "::1"} {
		if !probe(source, 2882).Connected {
			t.Fatal("baseline TCP failed", source)
		}
	}
	// These are explicit current-time packet fixtures, NOT manufactured SSH
	// events or an authenticated real Fail2ban capture. Normal M523 is separate.
	start := float64(time.Now().UnixNano()) / 1e9
	rows := []intrusionCurrentTicket{{IP: "127.0.0.92", Object: 1, Start: start - 50, Duration: 60, End: start + 10, Banned: true, BanCount: 1}, {IP: "127.0.0.93", Object: 2, Start: start - 47.75, Duration: 60, End: start + 12.25, Banned: true, BanCount: 1}, {IP: "::1", Object: 3, Start: start, Duration: -1, End: 253402300799, Banned: true, BanCount: 1}}
	p := intrusionStartupProtectionFixture(t, rows)
	// Derive again with the actual private NS; no product opt-in changes.
	g, e := intrusionBackendGuardDecode(p.Guard)
	if e != nil {
		t.Fatal(e)
	}
	p.Spec.NetNS = intrusionTargetNetNS()
	p.Frame.NetNS = p.Spec.NetNS
	module, _, _, e := renderIntrusionStartupGate(g, p.Guard, p.Current, p.Spec)
	if e != nil {
		t.Fatal(e)
	}
	p.ModuleSHA256 = core.Hash(string(module))
	p.Frame.ModuleSHA256 = p.ModuleSHA256
	p, e = planIntrusionStartupProtection(g, p.Guard, p.Current, p.Spec, p.ModuleSHA256, p.Frame)
	if e != nil {
		t.Fatal(e)
	}
	channel, e := openIntrusionNftCAS()
	if e != nil {
		t.Fatal(e)
	}
	defer channel.Close()
	generation, e := channel.generation(ctx)
	if e != nil {
		t.Fatal(e)
	}
	batch, _, e := intrusionNftStartupProtectionBatch(p, generation, 100, 200)
	if e != nil {
		t.Fatal(e)
	}
	if e = intrusionBackendExclusiveWrite(q, "packet-fixture.bin", batch); e != nil {
		t.Fatal(e)
	}
	save("original-private-intent.json", map[string]any{"model": p, "generation": generation, "actual_netns": channel.ns, "normal_armed_guard_or_Fail2ban_capture": false, "only_fixture_private_namespace_write": true})
	committed, e := channel.createStartupProtection(ctx, p, generation)
	if e != nil {
		t.Fatal("single actual atomic creation", e)
	}
	save("created.json", map[string]any{"original_generation": generation, "committed_generation": committed, "table": p.Table, "private_netns": channel.ns, "original_absolute_deadlines": p.Rows})
	current := read("-j", "list", "table", "inet", p.Table)
	if e = intrusionBackendExclusiveWrite(q, "created-nft.json", current); e != nil {
		t.Fatal(e)
	}
	policySamples := []sample{probe("127.0.0.92", 2882), probe("127.0.0.93", 2882), probe("::1", 2882), probe("127.0.0.94", 2882), probe("127.0.0.92", 2222)}
	save("initial-policy-samples.json", policySamples)
	if len(p.Ports) != 1 || p.Ports[0] != 2882 || policySamples[0].Connected || policySamples[1].Connected || policySamples[2].Connected || !policySamples[3].Connected || !policySamples[4].Connected {
		t.Fatal("actual family/source/port policy mismatch")
	}
	// A stale original generation is an explicit NEGATIVE transaction, not a
	// retry. Its socket retires and no kernel policy is committed.
	stale, e := openIntrusionNftCAS()
	if e != nil {
		t.Fatal(e)
	}
	_, staleErr := stale.mutateBatch(ctx, generation, len(p.Rows)+4, func(seq, port uint32) ([]byte, map[uint32][]byte, error) {
		return intrusionNftStartupProtectionBatch(p, generation, seq, port)
	})
	retired := stale.retired
	stale.Close()
	if staleErr == nil || !retired {
		t.Fatal("stale generation accepted")
	}
	actual, e := channel.generation(ctx)
	if e != nil || actual != committed {
		t.Fatal("aborted stale creation changed generation", e)
	}
	// EXCL cannot replace the table even at the correct current generation.
	collision, e := openIntrusionNftCAS()
	if e != nil {
		t.Fatal(e)
	}
	_, existsErr := collision.mutateBatch(ctx, committed, len(p.Rows)+4, func(seq, port uint32) ([]byte, map[uint32][]byte, error) {
		return intrusionNftStartupProtectionBatch(p, committed, seq, port)
	})
	collisionRetired := collision.retired
	collision.Close()
	if existsErr == nil || !collisionRetired {
		t.Fatal("exclusive original table replaced")
	}
	actual, e = channel.generation(ctx)
	if e != nil || actual != committed {
		t.Fatal("exclusive failure changed generation", e)
	}
	save("negative-transactions.json", map[string]any{"stale_error": staleErr.Error(), "stale_socket_retired": retired, "existing_table_error": existsErr.Error(), "collision_socket_retired": collisionRetired, "original_committed_generation_kept": actual})
	samples := []sample{}
	done := map[string]bool{}
	until := time.Now().Add(16 * time.Second)
	for !done[rows[0].IP] || !done[rows[1].IP] {
		for _, r := range rows[:2] {
			if done[r.IP] {
				continue
			}
			s := probe(r.IP, 2882)
			samples = append(samples, s)
			if s.Connected {
				if s.At < r.End {
					t.Fatal("original deadline extended/backdated fixture", s, r.End)
				}
				done[r.IP] = true
			}
		}
		if time.Now().After(until) {
			t.Fatal("absolute deadline failed to expire")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if probe("::1", 2882).Connected {
		t.Fatal("permanent ticket expired with finite tickets")
	}
	save("deadline-proof.json", map[string]any{"packet_fixtures_not_SSH": true, "samples": samples, "permanent_IPv6_still_rejected": true, "finite_exact_ends": p.Rows[:2], "no_manual_unban_or_relative_timeout_or_clock_change": true})
	var doc map[string][]map[string]map[string]any
	if json.Unmarshal(current, &doc) != nil {
		t.Fatal("original table receipt")
	}
	var handle uint64
	for _, o := range doc["nftables"] {
		if table := o["table"]; table != nil && table["family"] == "inet" && table["name"] == p.Table {
			f, ok := table["handle"].(float64)
			if !ok || f <= 0 || f > 1<<53-1 {
				t.Fatal("unknown original handle")
			}
			handle = uint64(f)
		}
	}
	if handle == 0 {
		t.Fatal("original created table handle absent")
	}
	afterDelete, e := channel.delete(ctx, committed, handle)
	if e != nil {
		t.Fatal("original handle cleanup", e)
	}
	final := read("-j", "list", "ruleset")
	if e = intrusionBackendExclusiveWrite(q, "final-nft.json", final); e != nil {
		t.Fatal(e)
	}
	if json.Unmarshal(final, &empty) != nil {
		t.Fatal("final namespace")
	}
	for _, o := range empty["nftables"] {
		if len(o) != 1 || o["metainfo"] == nil {
			t.Fatal("private fixture table remained")
		}
	}
	if !probe("::1", 2882).Connected {
		t.Fatal("private table cleanup did not release permanent fixture")
	}
	// Actual full existing limit, not only a serialized-size assertion. Finite
	// old packet fixtures are already past deadline and cannot block new traffic.
	many := make([]intrusionCurrentTicket, 512)
	for n := range many {
		many[n] = intrusionCurrentTicket{IP: fmt.Sprintf("192.0.%d.%d", n/256, n%256), Object: uint64(n + 1), Start: 1700000000, Duration: 600, End: 1700000600, Banned: true, BanCount: 1}
	}
	full := intrusionStartupProtectionFixture(t, many)
	fg, e := intrusionBackendGuardDecode(full.Guard)
	if e != nil {
		t.Fatal(e)
	}
	full.Spec.NetNS = channel.ns
	full.Frame.NetNS = channel.ns
	fm, _, _, e := renderIntrusionStartupGate(fg, full.Guard, full.Current, full.Spec)
	if e != nil {
		t.Fatal(e)
	}
	full.ModuleSHA256 = core.Hash(string(fm))
	full.Frame.ModuleSHA256 = full.ModuleSHA256
	full, e = planIntrusionStartupProtection(fg, full.Guard, full.Current, full.Spec, full.ModuleSHA256, full.Frame)
	if e != nil {
		t.Fatal(e)
	}
	save("full512-intent.json", map[string]any{"model": full, "generation": afterDelete, "explicit_expired_packet_fixtures": true})
	rcvBefore, _ := unix.GetsockoptInt(channel.fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
	fullGeneration, e := channel.createStartupProtection(ctx, full, afterDelete)
	if e != nil {
		t.Fatal("native complete512", e)
	}
	fullRaw := read("-j", "list", "table", "inet", full.Table)
	if e = intrusionBackendExclusiveWrite(q, "full512-nft.json", fullRaw); e != nil {
		t.Fatal(e)
	}
	var fullDoc map[string][]map[string]json.RawMessage
	if json.Unmarshal(fullRaw, &fullDoc) != nil {
		t.Fatal("full native512 response")
	}
	ruleCount := 0
	var fullHandle uint64
	for _, o := range fullDoc["nftables"] {
		if o["rule"] != nil {
			ruleCount++
		}
		if o["table"] != nil {
			var tab struct{ Handle uint64 }
			if json.Unmarshal(o["table"], &tab) != nil {
				t.Fatal("full table")
			}
			fullHandle = tab.Handle
		}
	}
	if ruleCount != 512 || fullHandle == 0 {
		t.Fatal("full native rule count/handle", ruleCount)
	}
	finalGeneration, e := channel.delete(ctx, fullGeneration, fullHandle)
	if e != nil {
		t.Fatal("full original handle cleanup", e)
	}
	finalFull := read("-j", "list", "ruleset")
	if e = intrusionBackendExclusiveWrite(q, "full512-final-nft.json", finalFull); e != nil {
		t.Fatal(e)
	}
	if json.Unmarshal(finalFull, &empty) != nil {
		t.Fatal("full final namespace")
	}
	for _, o := range empty["nftables"] {
		if len(o) != 1 || o["metainfo"] == nil {
			t.Fatal("full fixture table remained")
		}
	}
	rcvAfter, _ := unix.GetsockoptInt(channel.fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
	save("full512-result.json", map[string]any{"receive_buffer_before": rcvBefore, "receive_buffer_after": rcvAfter, "passed": true, "actual_rules": ruleCount, "created_generation": fullGeneration, "deleted_generation": finalGeneration, "table_handle": fullHandle, "one_atomic_batch_no_sysctl_change": true})
	save("native-result.json", map[string]any{"passed": true, "original_generation": generation, "created_generation": committed, "deleted_generation": afterDelete, "original_table_handle": handle, "actual_private_netns": channel.ns, "finite_packet_samples": len(samples), "normal_Core_API_or_service_switch": false, "private_tables_cleaned": true, "source_program": filepath.Base(exe)})
}
