//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"local/panel/internal/core"
)

const intrusionM527QA = "/var/lib/panel-m511-qa/m527-native-v2"

func TestOwnedM527StartupOriginAndUnknownConfirmation(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M527_ORIGIN") != "debian12-private-netns-original-create-marker" {
		t.Skip("fixed owned original marker QA")
	}
	host, _ := os.Hostname()
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, _ := os.Executable()
	machine, _ := os.ReadFile("/etc/machine-id")
	if host != "lima-panel-managed-m511-debian12" || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" || exe != intrusionM527QA+"/executor.test" || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" || os.Geteuid() != 0 {
		t.Fatal("original QA machine/boot/program")
	}
	var input struct {
		HostNetNS uint64 `json:"host_netns"`
	}
	ib, e := os.ReadFile(intrusionM527QA + "/input.json")
	if e != nil || json.Unmarshal(ib, &input) != nil || input.HostNetNS == 0 || intrusionTargetNetNS() == input.HostNetNS || intrusionTargetNetNS() == 0 {
		t.Fatal("private network required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	q, e := os.OpenRoot(intrusionM527QA)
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
		b, e := intrusionBackendGuardEncode(v)
		if e != nil {
			t.Fatal(e)
		}
		wire(n, b)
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
				t.Fatal("private namespace not empty")
			}
		}
	}
	model := func(rows []intrusionCurrentTicket) intrusionStartupProtectionModel {
		p := intrusionStartupProtectionFixture(t, rows)
		g, e := intrusionBackendGuardDecode(p.Guard)
		if e != nil {
			t.Fatal(e)
		}
		plan, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
		if e != nil {
			t.Fatal(e)
		}
		plan.BootID = string(boot[:len(boot)-1])
		plan, e = intrusionBackendPlanDerive(plan)
		if e != nil {
			t.Fatal(e)
		}
		g.Preparation, e = intrusionBackendGuardEncode(plan)
		if e != nil {
			t.Fatal(e)
		}
		g.Startup.BootID = plan.BootID
		g.Startup.PreparationSHA256 = core.Hash(string(g.Preparation))
		g, e = intrusionBackendGuardDerive(g)
		if e != nil {
			t.Fatal(e)
		}
		p.Guard, e = intrusionBackendGuardEncode(g)
		if e != nil {
			t.Fatal(e)
		}
		p.Spec.Boot = plan.BootID
		p.Spec.NetNS = intrusionTargetNetNS()
		p.Spec.GuardSHA256 = core.Hash(string(p.Guard))
		p.Frame.NetNS = p.Spec.NetNS
		p.Frame.GuardSHA256 = p.Spec.GuardSHA256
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
	observe := func(label string, c *intrusionNftCAS, record *os.Root, p intrusionStartupProtectionModel, g uint32) intrusionStartupProtectionOriginSnapshot {
		s, e := c.observeStartupProtectionOrigin(ctx, record, p, g)
		wire(label+"-table.bin", s.NativeTable)
		wire(label+"-full.json", s.Shape.Full)
		wire(label+"-directory.json", s.Shape.Directory)
		wire(label+"-rules.bin", s.Shape.NativeRules)
		if e != nil {
			save(label+"-error.json", map[string]any{"error": e.Error(), "socket_retired": c.retired})
			t.Fatal(label, e)
		}
		save(label+"-table-proof.json", s.Table)
		if s.Table.Present {
			save(label+"-shape-proof.json", s.Shape.Proof)
		}
		if s.Table.MutationAuthorized || s.Shape.Proof.MutationAuthorized || s.Shape.Proof.FullKernelVerified {
			t.Fatal("observation grants write/full-kernel authority")
		}
		return s
	}
	initial := read()
	empty(initial)
	wire("before-nft.json", initial)
	c := conn()
	before := gen(c)
	many := make([]intrusionCurrentTicket, 512)
	for n := range many {
		many[n] = intrusionCurrentTicket{IP: fmt.Sprintf("192.0.%d.%d", n/256, n%256), Object: uint64(n + 1), Start: 1700000000.5, Duration: 600, End: 1700000600.5, Banned: true, BanCount: 1}
	}
	p := model(many)
	save("known-model.json", p)
	known, _, e := intrusionBackendOpenPrivate(q, "known", true)
	if e != nil {
		t.Fatal(e)
	}
	defer known.Close()
	intent, e := prepareIntrusionStartupProtectionIntent(known, p, before)
	if e != nil {
		t.Fatal(e)
	}
	intentPin, _ := known.Lstat(intrusionStartupProtectionIntentLeaf)
	absent := observe("before-create", c, known, p, before)
	if absent.Table.Present || !absent.Table.AbsenceConfirmed {
		t.Fatal("exact absence not confirmed")
	}
	created, e := c.createStartupProtectionOrigin(ctx, p, intent)
	if e != nil {
		t.Fatal(e)
	}
	first := observe("known-created", c, known, p, created)
	if !first.Table.MarkerMatched || len(first.Shape.Proof.Rules.Rows) != 512 || len(first.Shape.Full) <= 256<<10 {
		t.Fatal("complete marked512 not read")
	}
	if e = recordIntrusionStartupProtectionOrigin(known, p, intent, created, first); e != nil {
		t.Fatal(e)
	}
	receipt, _ := os.ReadFile(known.Name() + "/" + intrusionStartupProtectionOriginLeaf)
	receiptPin, _ := known.Lstat(intrusionStartupProtectionOriginLeaf)
	if _, e = prepareIntrusionStartupProtectionIntent(known, p, before); e == nil {
		t.Fatal("existing attempt prepared twice")
	}
	second := observe("known-reread", c, known, p, created)
	ok, e := verifyIntrusionStartupProtectionOriginReceipt(known, p, intent, second)
	if e != nil || !ok {
		t.Fatal("original durable commit", e)
	}
	nowIntent, _ := known.Lstat(intrusionStartupProtectionIntentLeaf)
	nowReceipt, _ := known.Lstat(intrusionStartupProtectionOriginLeaf)
	again, _ := os.ReadFile(known.Name() + "/" + intrusionStartupProtectionOriginLeaf)
	if !intrusionCleanupRecordSame(intentPin, nowIntent) || !intrusionCleanupRecordSame(receiptPin, nowReceipt) || !bytes.Equal(receipt, again) {
		t.Fatal("read changed historical intent/receipt")
	}
	ordinary := conn()
	visible, e := ordinary.readStartupProtectionShape(ctx, p, created)
	if e != nil || visible.Proof.OriginVerified || visible.Proof.MutationAuthorized || visible.Proof.FullKernelVerified {
		t.Fatal("ordinary visible reader inferred opaque origin", e)
	}
	save("ordinary-visible-proof.json", visible.Proof)
	ordinary.Close()
	after, e := c.delete(ctx, created, first.Table.Handle)
	if e != nil {
		t.Fatal(e)
	}
	empty(read())
	// Explicit owned QA creates an unmarked table with the exact same model
	// and name. The original tagged record MUST NOT adopt that new object.
	save("unmarked-same-name-intent.json", map[string]any{"generation": after, "model": p, "test_fixture_only": true})
	unmarkedGen, e := c.createStartupProtection(ctx, p, after)
	if e != nil {
		t.Fatal(e)
	}
	unmarked := read()
	wire("unmarked-same-name-full.json", unmarked)
	objects, e := intrusionStartupShapeDocument(unmarked)
	if e != nil {
		t.Fatal(e)
	}
	var unmarkedHandle uint64
	for _, o := range objects {
		if x := o["table"]; x != nil && x["name"] == p.Table {
			unmarkedHandle, e = intrusionStartupJSONHandle(x["handle"])
			if e != nil {
				t.Fatal(e)
			}
		}
	}
	if unmarkedHandle == 0 || unmarkedHandle == first.Table.Handle {
		t.Fatal("same-name replacement not distinct")
	}
	_, bad, rejected := c.readStartupProtectionTable(ctx, p, intent, unmarkedGen)
	wire("unmarked-rejected-table.bin", bad)
	if rejected == nil || !c.retired {
		t.Fatal("same-name unmarked object adopted")
	}
	save("unmarked-rejection.json", map[string]any{"error": rejected.Error(), "old_handle": first.Table.Handle, "new_handle": unmarkedHandle, "socket_retired": true})
	c.Close()
	clean := conn()
	after, e = clean.delete(ctx, unmarkedGen, unmarkedHandle)
	if e != nil {
		t.Fatal(e)
	}
	empty(read())
	unknownModel := model([]intrusionCurrentTicket{{IP: "127.0.0.95", Object: 1, Start: 1700000000.5, Duration: 600, End: 1700000600.5, Banned: true, BanCount: 1}, {IP: "::1", Object: 2, Start: 1700000000, Duration: -1, End: 253402300799, Banned: true, BanCount: 1}})
	save("unknown-model.json", unknownModel)
	unknown, _, e := intrusionBackendOpenPrivate(q, "unknown", true)
	if e != nil {
		t.Fatal(e)
	}
	defer unknown.Close()
	unknownIntent, e := prepareIntrusionStartupProtectionIntent(unknown, unknownModel, after)
	if e != nil {
		t.Fatal(e)
	}
	unknownPin, _ := unknown.Lstat(intrusionStartupProtectionIntentLeaf)
	// Compiled test only: one actual atomic send, then close this socket
	// WITHOUT receiving any create ACK or read barrier. No retry is sent.
	lost := conn()
	seq := lost.seq + 1
	batch, _, e := intrusionNftStartupProtectionOriginBatch(unknownModel, unknownIntent, after, seq, lost.port)
	if e != nil {
		t.Fatal(e)
	}
	save("discard-create-ACK-intent.json", map[string]any{"generation": after, "seq": seq, "port": lost.port, "batch_SHA256": core.Hash(string(batch)), "sends": 1, "receive_calls": 0, "not_Root_SIGKILL_or_Core_HTTP_loss": true})
	if e = lost.send(ctx, batch); e != nil {
		t.Fatal(e)
	}
	lost.Close()
	query := conn()
	actual := gen(query)
	if actual != after+1 {
		t.Fatal("submitted unknown create not yet committed", actual, after)
	}
	confirmed := observe("unknown-observed", query, unknown, unknownModel, actual)
	if ok, e = verifyIntrusionStartupProtectionOriginReceipt(unknown, unknownModel, unknownIntent, confirmed); e != nil || ok {
		t.Fatal("unknown ACK manufactured historical receipt", e)
	}
	confirmedAgain := observe("unknown-reread", query, unknown, unknownModel, actual)
	currentPin, _ := unknown.Lstat(intrusionStartupProtectionIntentLeaf)
	if !intrusionCleanupRecordSame(unknownPin, currentPin) || confirmedAgain.Table.Handle != confirmed.Table.Handle {
		t.Fatal("unknown observation rewrote/redispatched")
	}
	if _, e = unknown.Lstat(intrusionStartupProtectionOriginLeaf); !os.IsNotExist(e) {
		t.Fatal("unknown historical result created")
	}
	wrong := conn()
	// A different nonce for the SAME exact model/name must not match this
	// object's opaque marker. Keep the real persisted unknown intent intact.
	wrongClaim, e := intrusionStartupProtectionIntentDecode(unknownModel, unknownIntent)
	if e != nil {
		t.Fatal(e)
	}
	wrongClaim.Nonce = core.ID()
	wrongIntent, e := intrusionBackendGuardEncode(wrongClaim)
	if e != nil {
		t.Fatal(e)
	}
	wire("different-marker-claim.json", wrongIntent)
	_, wrongRaw, rejected := wrong.readStartupProtectionTable(ctx, unknownModel, wrongIntent, actual)
	wire("wrong-original-marker-table.bin", wrongRaw)
	if rejected == nil || !wrong.retired {
		t.Fatal("different marked attempt adopted")
	}
	wrong.Close()
	save("wrong-original-marker-rejection.json", map[string]any{"error": rejected.Error(), "socket_retired": true})
	finalGen, e := query.delete(ctx, actual, confirmed.Table.Handle)
	if e != nil {
		t.Fatal(e)
	}
	gone := observe("after-delete", query, unknown, unknownModel, finalGen)
	if gone.Table.Present || !gone.Table.AbsenceConfirmed {
		t.Fatal("delete absence not confirmed")
	}
	final := read()
	empty(final)
	wire("final-nft.json", final)
	for _, r := range []*os.Root{known, unknown} {
		_, _, e := readIntrusionStartupProtectionIntent(r, map[bool]intrusionStartupProtectionModel{true: p, false: unknownModel}[r == known])
		if e != nil {
			t.Fatal(e)
		}
	}
	save("native-result.json", map[string]any{"passed": true, "private_netns": query.ns, "before_generation": before, "known_generation": created, "known_original_handle": first.Table.Handle, "exact_512_count": len(first.Shape.Proof.Rules.Rows), "known_JSON_bytes": len(first.Shape.Full), "known_intent_SHA256": core.Hash(string(intent)), "known_original_receipt_unchanged": true, "unmarked_same_name_generation": unmarkedGen, "unmarked_new_handle": unmarkedHandle, "unmarked_and_different_marker_rejected": true, "unknown_generation": actual, "unknown_intent_SHA256": core.Hash(string(unknownIntent)), "unknown_original_handle": confirmed.Table.Handle, "unknown_actual_atomic_sends": 1, "unknown_create_ACK_receives": 0, "unknown_commit_receipt_absent": true, "unknown_passive_reads": 2, "final_generation": finalGen, "native_absence_before_and_after_confirmed": true, "private_namespace_empty": true, "normal_guard_Root_kill_Core_API_service_switch_or_independent_cleanup": false, "full_kernel_verified": false, "mutation_authorized": false})
}
