//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionM525QA = "/var/lib/panel-m511-qa/m525-native-v1"

// Only this compiled owned QA may replace its own fixture rule. This helper
// does not enter the production executable, RPC or CLI fault surface.
func intrusionM525ReplaceRule(p intrusionStartupProtectionModel, row intrusionStartupProtectionRow, handle uint64, generation, seq, port uint32) ([]byte, map[uint32][]byte, error) {
	h := make([]byte, 8)
	binary.BigEndian.PutUint64(h, handle)
	begin := intrusionNftMessage(0x10, unix.NLM_F_REQUEST, seq, port, 0, 10, intrusionNftAttr(1, intrusionStartupU32(generation)))
	attrs := intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupZ(p.Table)), intrusionNftAttr(2, intrusionStartupZ("input")), intrusionNftAttr(3, h), intrusionNftAttr(4|unix.NLA_F_NESTED, intrusionStartupProtectionRule(row)))
	replace := intrusionNftMessage(10<<8|6, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_REPLACE, seq+1, port, 1, 0, attrs)
	end := intrusionNftMessage(0x11, unix.NLM_F_REQUEST, seq+2, port, 0, 10, nil)
	return intrusionStartupAttrs(begin, replace, end), map[uint32][]byte{seq: begin, seq + 1: replace, seq + 2: end}, nil
}

func TestOwnedM525StartupProtectionExactReadback(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M525_READ") != "debian12-private-netns-exact-rule-readback" {
		t.Skip("fixed owned native readback QA")
	}
	host, _ := os.Hostname()
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, _ := os.Executable()
	machine, _ := os.ReadFile("/etc/machine-id")
	if host != "lima-panel-managed-m511-debian12" || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" || exe != intrusionM525QA+"/executor.test" || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" || os.Geteuid() != 0 {
		t.Fatal("fixed original owned machine/boot/program")
	}
	input, e := os.ReadFile(intrusionM525QA + "/input.json")
	if e != nil {
		t.Fatal(e)
	}
	var env struct {
		HostNetNS uint64 `json:"host_netns"`
	}
	if json.Unmarshal(input, &env) != nil || env.HostNetNS == 0 || intrusionTargetNetNS() == env.HostNetNS || intrusionTargetNetNS() == 0 {
		t.Fatal("private network required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	q, e := os.OpenRoot(intrusionM525QA)
	if e != nil {
		t.Fatal(e)
	}
	defer q.Close()
	save := func(n string, v any) {
		b, e := intrusionBackendGuardEncode(v)
		if e != nil {
			t.Fatal(e)
		}
		if e = intrusionBackendExclusiveWrite(q, n, b); e != nil {
			t.Fatal(e)
		}
	}
	wire := func(n string, b []byte) {
		if e = intrusionBackendExclusiveWrite(q, n, b); e != nil {
			t.Fatal(e)
		}
	}
	read := func(args ...string) []byte {
		b, e := exec.CommandContext(ctx, "/usr/sbin/nft", args...).CombinedOutput()
		if e != nil {
			t.Fatal(e, string(b))
		}
		return b
	}
	empty := func(b []byte) {
		var doc map[string][]map[string]json.RawMessage
		if json.Unmarshal(b, &doc) != nil {
			t.Fatal("unknown namespace")
		}
		for _, o := range doc["nftables"] {
			if len(o) != 1 || o["metainfo"] == nil {
				t.Fatal("private namespace not empty")
			}
		}
	}
	initial := read("-j", "list", "ruleset")
	empty(initial)
	wire("before-nft.json", initial)
	conn := func() *intrusionNftCAS {
		c, e := openIntrusionNftCAS()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(c.Close)
		return c
	}
	model := func(rows []intrusionCurrentTicket) intrusionStartupProtectionModel {
		p := intrusionStartupProtectionFixture(t, rows)
		g, e := intrusionBackendGuardDecode(p.Guard)
		if e != nil {
			t.Fatal(e)
		}
		p.Spec.NetNS = intrusionTargetNetNS()
		p.Frame.NetNS = p.Spec.NetNS
		m, _, _, e := renderIntrusionStartupGate(g, p.Guard, p.Current, p.Spec)
		if e != nil {
			t.Fatal(e)
		}
		p.ModuleSHA256 = core.Hash(string(m))
		p.Frame.ModuleSHA256 = p.ModuleSHA256
		p, e = planIntrusionStartupProtection(g, p.Guard, p.Current, p.Spec, p.ModuleSHA256, p.Frame)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	tableHandle := func(b []byte) uint64 {
		var d map[string][]map[string]json.RawMessage
		if json.Unmarshal(b, &d) != nil {
			t.Fatal("table json")
		}
		for _, o := range d["nftables"] {
			if o["table"] != nil {
				var v struct{ Handle uint64 }
				if json.Unmarshal(o["table"], &v) != nil || v.Handle == 0 {
					t.Fatal("table handle")
				}
				return v.Handle
			}
		}
		t.Fatal("no original table handle")
		return 0
	}
	rows := []intrusionCurrentTicket{{IP: "127.0.0.95", Object: 1, Start: 1700000000.5, Duration: 600, End: 1700000600.5, Banned: true, BanCount: 1}, {IP: "::1", Object: 2, Start: 1700000000, Duration: -1, End: 253402300799, Banned: true, BanCount: 1}}
	p := model(rows)
	c := conn()
	before, e := c.generation(ctx)
	if e != nil {
		t.Fatal(e)
	}
	save("original-intent.json", map[string]any{"model": p, "generation": before, "packet_fixtures_not_SSH_or_fresh_guard": true})
	generation, e := c.createStartupProtection(ctx, p, before)
	if e != nil {
		t.Fatal(e)
	}
	proof, raw, e := c.readStartupProtectionRules(ctx, p, generation)
	wire("original-rules.bin", raw)
	if e != nil {
		t.Fatal("exact original binary rules", e)
	}
	save("original-proof.json", proof)
	if len(proof.Rows) != 2 || proof.Rows[0].EndNS != 1700000600500000000 || !proof.Rows[1].Permanent || proof.WholeProtectionVerified || proof.MutationAuthorized {
		t.Fatal("proof scope or precision", proof)
	}
	originalJSON := read("-j", "list", "table", "inet", p.Table)
	wire("original-nft.json", originalJSON)
	handle := tableHandle(originalJSON)
	changed := p.Rows[0]
	changed.EndNS++
	save("one-ns-change-intent.json", map[string]any{"generation": generation, "handle": proof.Rows[0].Handle, "explicit_private_QA_change_only": true, "new_end_ns": changed.EndNS})
	changedGeneration, e := c.mutateBatch(ctx, generation, 1, func(seq, port uint32) ([]byte, map[uint32][]byte, error) {
		return intrusionM525ReplaceRule(p, changed, proof.Rows[0].Handle, generation, seq, port)
	})
	if e != nil {
		t.Fatal(e)
	}
	changedJSON := read("-j", "list", "table", "inet", p.Table)
	wire("one-ns-change-nft.json", changedJSON)
	if !bytes.Equal(originalJSON, changedJSON) {
		t.Fatal("fixture did not preserve formatter's same seconds output")
	}
	_, badRaw, rejected := c.readStartupProtectionRules(ctx, p, changedGeneration)
	wire("one-ns-rejected-rules.bin", badRaw)
	if rejected == nil || !c.retired || len(badRaw) == 0 {
		t.Fatal("one ns change not rejected and kept", rejected)
	}
	save("one-ns-rejection.json", map[string]any{"error": rejected.Error(), "read_socket_retired": c.retired, "original_nft_JSON_identical": true, "raw_rejected_SHA256": core.Hash(string(badRaw)), "new_generation": changedGeneration})
	c.Close()
	// Explicit new QA restoration, never a replay of the ambiguous old mutation.
	restore := conn()
	actual, e := restore.generation(ctx)
	if e != nil || actual != changedGeneration {
		t.Fatal("restore generation", e)
	}
	save("explicit-fixture-restore-intent.json", map[string]any{"generation": actual, "original_handle": proof.Rows[0].Handle, "restore_original_end_ns": p.Rows[0].EndNS})
	restored, e := restore.mutateBatch(ctx, actual, 1, func(seq, port uint32) ([]byte, map[uint32][]byte, error) {
		return intrusionM525ReplaceRule(p, p.Rows[0], proof.Rows[0].Handle, actual, seq, port)
	})
	if e != nil {
		t.Fatal(e)
	}
	restoredProof, restoredRaw, e := restore.readStartupProtectionRules(ctx, p, restored)
	wire("restored-rules.bin", restoredRaw)
	if e != nil || restoredProof.ShapeSHA256 != proof.ShapeSHA256 {
		t.Fatal("exact original shape not restored", e)
	}
	save("restored-proof.json", restoredProof)
	stale := conn()
	_, _, staleError := stale.readStartupProtectionRules(ctx, p, generation)
	if staleError == nil || !stale.retired {
		t.Fatal("stale read admitted")
	}
	stale.Close()
	save("stale-read-refusal.json", map[string]any{"error": staleError.Error(), "socket_retired": true, "no_mutation": true})
	after, e := restore.delete(ctx, restored, handle)
	if e != nil {
		t.Fatal(e)
	}
	empty(read("-j", "list", "ruleset"))
	many := make([]intrusionCurrentTicket, 512)
	for i := range many {
		many[i] = intrusionCurrentTicket{IP: fmt.Sprintf("192.0.%d.%d", i/256, i%256), Object: uint64(i + 1), Start: 1700000000.5, Duration: 600, End: 1700000600.5, Banned: true, BanCount: 1}
	}
	full := model(many)
	save("full512-intent.json", map[string]any{"model": full, "generation": after, "explicit_expired_packet_fixtures": true})
	fullGeneration, e := restore.createStartupProtection(ctx, full, after)
	if e != nil {
		t.Fatal(e)
	}
	fullProof, fullRaw, e := restore.readStartupProtectionRules(ctx, full, fullGeneration)
	wire("full512-rules.bin", fullRaw)
	if e != nil || len(fullProof.Rows) != 512 {
		t.Fatal("full exact512 read", e)
	}
	save("full512-proof.json", fullProof)
	fullJSON := read("-j", "list", "table", "inet", full.Table)
	wire("full512-nft.json", fullJSON)
	last, e := restore.delete(ctx, fullGeneration, tableHandle(fullJSON))
	if e != nil {
		t.Fatal(e)
	}
	final := read("-j", "list", "ruleset")
	empty(final)
	wire("final-nft.json", final)
	save("native-result.json", map[string]any{"passed": true, "original_generation": before, "first_created_generation": generation, "one_ns_changed_generation": changedGeneration, "restored_generation": restored, "first_deleted_generation": after, "full512_created_generation": fullGeneration, "final_deleted_generation": last, "exact_512_count": len(fullProof.Rows), "private_netns": restore.ns, "one_ns_actual_change_rejected_despite_identical_nft_JSON": true, "full_table_chain_set_ownership_or_normal_guard_verified": false, "Core_API_or_service_switch": false, "private_namespace_empty": true})
}
