//go:build linux

package executor

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"math/big"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func intrusionStartupProtectionFixture(t *testing.T, rows []intrusionCurrentTicket) intrusionStartupProtectionModel {
	t.Helper()
	_, g, guard, current, spec := intrusionStartupGateFixture(t)
	module, _, _, e := renderIntrusionStartupGate(g, guard, current, spec)
	if e != nil {
		t.Fatal(e)
	}
	sha := core.Hash(string(module))
	wire := intrusionLiveBanWire{Format: 1, PID: spec.Manager.PID, ProcessStart: spec.Manager.Start, Version: spec.Version, Bans: []string{}}
	for _, r := range rows {
		end := time.Unix(int64(r.End), 0).UTC().Format("2006-01-02 15:04:05")
		if r.Duration == -1 {
			end = "9999-12-31 23:59:59"
		}
		wire.Bans = append(wire.Bans, r.IP+" \t"+time.Unix(int64(r.Start), 0).UTC().Format("2006-01-02 15:04:05")+" + "+new(big.Int).SetInt64(r.Duration).String()+" = "+end)
	}
	f := intrusionCurrentFrame{Format: 1, ID: spec.ID, Attempt: spec.Attempt, Control: spec.Control, GuardSHA256: spec.GuardSHA256, ModuleSHA256: sha, Phase: "checked", Deadline: spec.DeadlineBoottimeNS, NetNS: spec.NetNS, PID: spec.Manager.PID, Start: spec.Manager.Start, Rows: rows, Wire: wire}
	p, e := planIntrusionStartupProtection(g, guard, current, spec, sha, f)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func intrusionStartupProtectionFixtureRows() []intrusionCurrentTicket {
	return []intrusionCurrentTicket{{IP: "127.0.0.92", Object: 10, Start: 1793995771.36835, Duration: 600, End: 1793996371.36835, Banned: true, BanCount: 1}, {IP: "2001:db8::92", Object: 11, Start: 1793995771.125, Duration: -1, End: 253402300799, Banned: true, BanCount: 1}}
}

func TestIntrusionStartupProtectionExactDeadlineNoExtension(t *testing.T) {
	for _, end := range []float64{1, 1.000000001, 1793996371.36835, math.Nextafter(1793996371.36835, math.Inf(1)), 18446744073.0} {
		n, e := intrusionStartupTicketEndNS(end)
		if e != nil {
			t.Fatal(e)
		}
		actual := new(big.Rat).SetFrac(new(big.Int).SetUint64(n), big.NewInt(1000000000))
		original := new(big.Rat).SetFloat64(end)
		if actual.Cmp(original) > 0 {
			t.Fatal("deadline extended", end, n)
		}
		gap := new(big.Rat).Sub(original, actual)
		if gap.Sign() < 0 || gap.Cmp(big.NewRat(1, 1000000000)) >= 0 {
			t.Fatal("deadline reduced by more than one ns")
		}
	}
	for _, bad := range []float64{0, -1, math.NaN(), math.Inf(1), math.Inf(-1), 18446744074.0} {
		if _, e := intrusionStartupTicketEndNS(bad); e == nil {
			t.Fatal("unknown or overflowing deadline")
		}
	}
}
func TestIntrusionStartupProtectionOriginalModelAndRefusals(t *testing.T) {
	p := intrusionStartupProtectionFixture(t, intrusionStartupProtectionFixtureRows())
	if p.MutationAuthorized || p.Rows[0].Permanent || !p.Rows[1].Permanent || p.Rows[1].EndNS != 0 || validateIntrusionStartupProtectionModel(p) != nil {
		t.Fatal("original fixture")
	}
	raw, _ := json.Marshal(p)
	for _, kind := range []string{"table", "port", "row-address", "deadline", "permanent", "spec", "module", "frame", "authorized", "guard", "nil-rows"} {
		t.Run(kind, func(t *testing.T) {
			var x intrusionStartupProtectionModel
			if json.Unmarshal(raw, &x) != nil {
				t.Fatal("fixture")
			}
			switch kind {
			case "table":
				x.Table = "administrator"
			case "port":
				x.Ports[0] = 53
			case "row-address":
				x.Rows[0].IP = "127.0.0.93"
			case "deadline":
				x.Rows[0].EndNS++
			case "permanent":
				x.Rows[0].Permanent = true
			case "spec":
				x.Spec.Format = 2
			case "module":
				x.ModuleSHA256 = core.Hash("other")
			case "frame":
				x.Frame.Rows[0].Start++
			case "authorized":
				x.MutationAuthorized = true
			case "guard":
				x.Guard = append(x.Guard, ' ')
			case "nil-rows":
				x.Rows = nil
			}
			if _, _, e := intrusionNftStartupProtectionBatch(x, 7, 100, 200); e == nil {
				t.Fatal("changed complete source accepted")
			}
		})
	}
	// Output is a canonical clone, preserving caller ownership of source maps.
	p.Current.SSHPorts[0]++
	if validateIntrusionStartupProtectionModel(p) == nil {
		t.Fatal("changed original ports accepted")
	}
}
func TestIntrusionStartupProtectionClosedAtomicWire(t *testing.T) {
	p := intrusionStartupProtectionFixture(t, intrusionStartupProtectionFixtureRows())
	b, requests, e := intrusionNftStartupProtectionBatch(p, 7, 100, 200)
	if e != nil {
		t.Fatal(e)
	}
	messages, e := intrusionNftSplitLimited(b, 200, len(p.Rows)+6)
	if e != nil || len(messages) != 8 || len(requests) != 8 {
		t.Fatal(e, len(messages))
	}
	want := []uint16{0x10, 10 << 8, 10<<8 | 3, 10<<8 | 9, 10<<8 | 12, 10<<8 | 6, 10<<8 | 6, 0x11}
	for i, m := range messages {
		if binary.NativeEndian.Uint16(m[4:]) != want[i] || binary.NativeEndian.Uint32(m[8:]) != 100+uint32(i) {
			t.Fatal("unknown native command or sequence")
		}
		if i > 0 && i < len(messages)-1 && m[16] != 1 {
			t.Fatal("non-inet mutation")
		}
	}
	if !bytes.Equal(messages[0][20:], intrusionNftAttr(1, intrusionStartupU32(7))) {
		t.Fatal("lost original generation")
	}
	if binary.NativeEndian.Uint16(messages[1][6:])&unix.NLM_F_EXCL == 0 || bytes.Contains(b, []byte("flush")) {
		t.Fatal("not create-only")
	}
	finite := intrusionStartupProtectionRule(p.Rows[0])
	permanent := intrusionStartupProtectionRule(p.Rows[1])
	end := make([]byte, 8)
	binary.BigEndian.PutUint64(end, p.Rows[0].EndNS)
	if !bytes.Contains(finite, []byte("byteorder\x00")) || !bytes.Contains(finite, end) || bytes.Contains(permanent, []byte("byteorder\x00")) {
		t.Fatal("absolute ns/endless semantics")
	}
	if !bytes.Contains(finite, intrusionStartupMeta(30)) || !bytes.Contains(finite, intrusionStartupCmp(2, end)) {
		t.Fatal("missing host-real-ns and strict upper bound")
	}
	for _, x := range []struct{ g, s, p uint32 }{{0, 100, 200}, {^uint32(0), 100, 200}, {7, 0, 200}, {7, ^uint32(0) - 2, 200}, {7, 100, 0}} {
		if _, _, e := intrusionNftStartupProtectionBatch(p, x.g, x.s, x.p); e == nil {
			t.Fatal("unknown generation/sequence/port")
		}
	}
}
func TestIntrusionStartupProtectionComplete512AndEmpty(t *testing.T) {
	rows := make([]intrusionCurrentTicket, 512)
	for i := range rows {
		ip := netip.AddrFrom4([4]byte{192, 0, byte(i / 256), byte(i % 256)})
		rows[i] = intrusionCurrentTicket{IP: ip.String(), Object: uint64(i + 1), Start: 1700000000, Duration: 600, End: 1700000600, Banned: true, BanCount: 1}
	}
	p := intrusionStartupProtectionFixture(t, rows)
	batch, requests, e := intrusionNftStartupProtectionBatch(p, 7, 100, 200)
	if e != nil || len(batch) > 1<<20 || len(requests) != 518 {
		t.Fatal("full supported range", len(batch), e)
	}
	p = intrusionStartupProtectionFixture(t, []intrusionCurrentTicket{})
	_, r, e := intrusionNftStartupProtectionBatch(p, 7, 100, 200)
	if e != nil || len(r) != 6 {
		t.Fatal("known empty original inventory", e)
	}
}
