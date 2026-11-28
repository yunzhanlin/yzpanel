//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

const intrusionM526QA = "/var/lib/panel-m511-qa/m526-native-v1"

func TestOwnedM526StartupCompleteShape(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M526_SHAPE") != "debian12-private-netns-complete-target-shape" {
		t.Skip("fixed owned complete-shape QA")
	}
	host, _ := os.Hostname()
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, _ := os.Executable()
	machine, _ := os.ReadFile("/etc/machine-id")
	if host != "lima-panel-managed-m511-debian12" || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" || exe != intrusionM526QA+"/executor.test" || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" || os.Geteuid() != 0 {
		t.Fatal("fixed original machine/boot/executable")
	}
	input, e := os.ReadFile(intrusionM526QA + "/input.json")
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
	q, e := os.OpenRoot(intrusionM526QA)
	if e != nil {
		t.Fatal(e)
	}
	defer q.Close()
	wire := func(n string, b []byte) {
		if e := intrusionBackendExclusiveWrite(q, n, b); e != nil {
			t.Fatal(e)
		}
	}
	save := func(n string, v any) {
		b, e := json.MarshalIndent(v, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		wire(n, append(b, '\n'))
	}
	read := func() []byte {
		b, e := readIntrusionStartupShapeJSON(ctx, false)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	empty := func(b []byte) {
		objects, e := intrusionStartupShapeDocument(b)
		if e != nil {
			t.Fatal(e)
		}
		for _, o := range objects {
			if len(o) != 1 || o["metainfo"] == nil {
				t.Fatal("namespace not empty")
			}
		}
	}
	conn := func() *intrusionNftCAS {
		c, e := openIntrusionNftCAS()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(c.Close)
		return c
	}
	gen := func(c *intrusionNftCAS) uint32 {
		g, e := c.generation(ctx)
		if e != nil {
			t.Fatal(e)
		}
		return g
	}
	fixture := func(rows []intrusionCurrentTicket) intrusionStartupProtectionModel {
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
	snapshot := func(label string, c *intrusionNftCAS, p intrusionStartupProtectionModel, g uint32) intrusionStartupProtectionShapeSnapshot {
		s, e := c.readStartupProtectionShape(ctx, p, g)
		wire(label+"-full.json", s.Full)
		wire(label+"-directory.json", s.Directory)
		wire(label+"-rules.bin", s.NativeRules)
		if e != nil {
			t.Fatal(label, e)
		}
		save(label+"-proof.json", s.Proof)
		wire(label+"-remaining.json", s.RemainingRuleset)
		wire(label+"-remaining-tables.json", s.RemainingDirectory)
		if !s.Proof.CurrentShapeVerified || s.Proof.OriginVerified || s.Proof.FullKernelVerified || s.Proof.MutationAuthorized {
			t.Fatal("scope escalated")
		}
		return s
	}
	// Test-only fixed CLI changes in this private namespace. Each intent is
	// exclusive before one invocation; no runtime/RPC fault or general dispatch.
	qaChange := func(label, script string) {
		wire(label+"-intent.nft", []byte(script))
		cmd := exec.CommandContext(ctx, "/usr/sbin/nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
		b, e := cmd.CombinedOutput()
		wire(label+"-output.txt", b)
		if e != nil {
			t.Fatal(label, e, string(b))
		}
	}
	initial := read()
	empty(initial)
	wire("before-nft.json", initial)
	qaChange("decoy-create", "add table inet panel_m526_decoy\nadd chain inet panel_m526_decoy untouched\nadd rule inet panel_m526_decoy untouched counter accept\n")
	decoyOriginal := read()
	wire("decoy-original.json", decoyOriginal)
	objects, e := intrusionStartupShapeDocument(decoyOriginal)
	if e != nil {
		t.Fatal(e)
	}
	var decoyHandle uint64
	for _, o := range objects {
		if table := o["table"]; table != nil && table["name"] == "panel_m526_decoy" {
			decoyHandle, e = intrusionStartupJSONHandle(table["handle"])
			if e != nil {
				t.Fatal(e)
			}
		}
	}
	if decoyHandle == 0 {
		t.Fatal("no original decoy handle")
	}
	c := conn()
	before := gen(c)
	p := fixture([]intrusionCurrentTicket{{IP: "127.0.0.95", Object: 1, Start: 1700000000.5, Duration: 600, End: 1700000600.5, Banned: true, BanCount: 1}, {IP: "::1", Object: 2, Start: 1700000000, Duration: -1, End: 253402300799, Banned: true, BanCount: 1}})
	save("original-intent.json", map[string]any{"model": p, "generation": before, "decoy_handle": decoyHandle, "packet_fixtures_not_SSH_or_fresh_guard": true})
	created, e := c.createStartupProtection(ctx, p, before)
	if e != nil {
		t.Fatal(e)
	}
	original := snapshot("original", c, p, created)
	if !bytes.Contains(original.RemainingRuleset, []byte("untouched")) || len(original.Proof.Rules.Rows) != 2 {
		t.Fatal("decoy remainder or original rows")
	}
	qaChange("extra-empty-chain", "add chain inet "+p.Table+" unexpected_empty\n")
	changed := gen(c)
	rules, raw, e := c.readStartupProtectionRules(ctx, p, changed)
	wire("extra-chain-rules.bin", raw)
	if e != nil || rules.ShapeSHA256 != original.Proof.Rules.ShapeSHA256 {
		t.Fatal("extra empty chain changed rule proof", e)
	}
	bad, rejected := c.readStartupProtectionShape(ctx, p, changed)
	wire("extra-chain-rejected-full.json", bad.Full)
	wire("extra-chain-rejected-rules.bin", bad.NativeRules)
	if rejected == nil || !c.retired {
		t.Fatal("extra empty chain accepted")
	}
	save("extra-chain-rejection.json", map[string]any{"error": rejected.Error(), "socket_retired": true, "rules_unchanged": true, "generation": changed})
	c.Close()
	qaChange("explicit-remove-extra-chain", "delete chain inet "+p.Table+" unexpected_empty\n")
	restore := conn()
	restored := gen(restore)
	again := snapshot("restored", restore, p, restored)
	if again.Proof.TargetShapeSHA256 != original.Proof.TargetShapeSHA256 || again.Proof.RemainingDocumentSHA256 != original.Proof.RemainingDocumentSHA256 {
		t.Fatal("explicit restored shape differs")
	}
	stale := conn()
	_, e = stale.readStartupProtectionShape(ctx, p, created)
	if e == nil || !stale.retired {
		t.Fatal("stale generation accepted")
	}
	stale.Close()
	save("stale-rejection.json", map[string]any{"error": e.Error(), "no_mutation": true})
	after, e := restore.delete(ctx, restored, original.Proof.TableHandle)
	if e != nil {
		t.Fatal(e)
	}
	zero := fixture([]intrusionCurrentTicket{})
	save("zero-row-intent.json", map[string]any{"model": zero, "generation": after})
	zeroGen, e := restore.createStartupProtection(ctx, zero, after)
	if e != nil {
		t.Fatal(e)
	}
	zeroProof := snapshot("zero-row", restore, zero, zeroGen)
	qaChange("zero-row-change-portset", "delete set inet "+zero.Table+" ports\nadd set inet "+zero.Table+" ports { type inet_service; flags constant; elements = { 22 }; }\n")
	portGen := gen(restore)
	zeroRules, zeroRaw, e := restore.readStartupProtectionRules(ctx, zero, portGen)
	wire("wrong-portset-rules.bin", zeroRaw)
	if e != nil || len(zeroRules.Rows) != 0 {
		t.Fatal("empty exact raw proof", e)
	}
	bad, rejected = restore.readStartupProtectionShape(ctx, zero, portGen)
	wire("wrong-portset-rejected-full.json", bad.Full)
	wire("wrong-portset-rejected-rules.bin", bad.NativeRules)
	if rejected == nil || !restore.retired {
		t.Fatal("wrong complete portset accepted")
	}
	save("wrong-portset-rejection.json", map[string]any{"error": rejected.Error(), "socket_retired": true, "raw_rule_count": 0, "generation": portGen})
	restore.Close()
	clean := conn()
	if gen(clean) != portGen {
		t.Fatal("cleanup generation changed")
	}
	after, e = clean.delete(ctx, portGen, zeroProof.Proof.TableHandle)
	if e != nil {
		t.Fatal(e)
	}
	many := make([]intrusionCurrentTicket, 512)
	for i := range many {
		many[i] = intrusionCurrentTicket{IP: fmt.Sprintf("192.0.%d.%d", i/256, i%256), Object: uint64(i + 1), Start: 1700000000.5, Duration: 600, End: 1700000600.5, Banned: true, BanCount: 1}
	}
	full := fixture(many)
	save("full512-intent.json", map[string]any{"model": full, "generation": after})
	fullGen, e := clean.createStartupProtection(ctx, full, after)
	if e != nil {
		t.Fatal(e)
	}
	fullProof := snapshot("full512", clean, full, fullGen)
	if len(fullProof.Proof.Rules.Rows) != 512 || len(fullProof.Full) <= 256<<10 || fullProof.Proof.RemainingDocumentSHA256 != original.Proof.RemainingDocumentSHA256 {
		t.Fatal("full512 target or decoy preservation", len(fullProof.Full))
	}
	last, e := clean.delete(ctx, fullGen, fullProof.Proof.TableHandle)
	if e != nil {
		t.Fatal(e)
	}
	decoyAfter := read()
	wire("decoy-after.json", decoyAfter)
	if !bytes.Equal(decoyOriginal, decoyAfter) {
		t.Fatal("non-target table/chain/rule metadata changed")
	}
	finalGen, e := clean.delete(ctx, last, decoyHandle)
	if e != nil {
		t.Fatal(e)
	}
	final := read()
	empty(final)
	wire("final-nft.json", final)
	save("native-result.json", map[string]any{"passed": true, "private_netns": clean.ns, "original_generation": before, "original_created_generation": created, "extra_chain_generation": changed, "restored_generation": restored, "zero_row_generation": zeroGen, "wrong_portset_generation": portGen, "full512_generation": fullGen, "final_generation": finalGen, "exact_512_count": len(fullProof.Proof.Rules.Rows), "full512_JSON_bytes": len(fullProof.Full), "extra_empty_chain_rejected_with_rules_identical": true, "wrong_portset_rejected_with_raw_zero_rules": true, "non_target_JSON_byte_identical": true, "private_namespace_empty": true, "origin_verified": false, "full_kernel_verified": false, "normal_armed_guard_Core_API_or_service_switch": false})
}
