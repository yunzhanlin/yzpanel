//go:build linux

package executor

import (
	"bytes"
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

// Construct the documented kernel 6.1 dump form: noflag nested lists, FLAGS
// rather than transient lookup SET_ID, typed counter values and rule position.
func intrusionStartupNativeKernelFixture(t *testing.T, p intrusionStartupProtectionModel, index int, previous uint64, packets, octets uint64) []byte {
	t.Helper()
	exprs, e := intrusionStartupNLAList(intrusionStartupProtectionRule(p.Rows[index]), 0)
	if e != nil {
		t.Fatal(e)
	}
	var all []byte
	for _, x := range exprs {
		m, e := intrusionStartupNLAMap(x.Data, 0)
		if e != nil {
			t.Fatal(e)
		}
		data := m[2].Data
		switch string(m[1].Data) {
		case "lookup\x00":
			data = intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupZ("ports")), intrusionNftAttr(2, intrusionStartupU32(1)), intrusionNftAttr(5, intrusionStartupU32(0)))
		case "counter\x00":
			a, b := make([]byte, 8), make([]byte, 8)
			binary.BigEndian.PutUint64(a, octets)
			binary.BigEndian.PutUint64(b, packets)
			data = intrusionStartupAttrs(intrusionNftAttr(1, a), intrusionNftAttr(3, nil), intrusionNftAttr(2, b))
		}
		all = append(all, intrusionNftAttr(1, intrusionStartupAttrs(intrusionNftAttr(1, m[1].Data), intrusionNftAttr(2, data)))...)
	}
	h := make([]byte, 8)
	binary.BigEndian.PutUint64(h, uint64(index+30))
	attrs := intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupZ(p.Table)), intrusionNftAttr(2, intrusionStartupZ("input")), intrusionNftAttr(3, h))
	if previous > 0 {
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, previous)
		attrs = append(attrs, intrusionNftAttr(8, nil)...)
		attrs = append(attrs, intrusionNftAttr(6, b)...)
	}
	attrs = append(attrs, intrusionNftAttr(4, all)...)
	return intrusionNftMessage(10<<8|6, unix.NLM_F_MULTI|unix.NLM_F_APPEND, 100, 200, 1, 7, attrs)
}
func TestIntrusionStartupNativeRuleExactBinaryAndCounters(t *testing.T) {
	p := intrusionStartupProtectionFixture(t, intrusionStartupProtectionFixtureRows())
	m := intrusionStartupNativeKernelFixture(t, p, 0, 0, 9, 400)
	out, e := intrusionStartupNativeRuleDecode(m, p, 0, 0, 7, 100, 200)
	if e != nil || out.EndNS != p.Rows[0].EndNS || out.Packets != 9 || out.Bytes != 400 {
		t.Fatal(out, e)
	}
	next := intrusionStartupNativeKernelFixture(t, p, 1, out.Handle, 1, 60)
	r, e := intrusionStartupNativeRuleDecode(next, p, 1, out.Handle, 7, 100, 200)
	if e != nil || !r.Permanent || r.EndNS != 0 {
		t.Fatal(r, e)
	}
	altered := bytes.Clone(m)
	old := make([]byte, 8)
	binary.BigEndian.PutUint64(old, p.Rows[0].EndNS)
	at := bytes.Index(altered, old)
	if at < 0 {
		t.Fatal("no binary deadline")
	}
	binary.BigEndian.PutUint64(altered[at:], p.Rows[0].EndNS+1)
	if _, e = intrusionStartupNativeRuleDecode(altered, p, 0, 0, 7, 100, 200); e == nil {
		t.Fatal("one ns changed deadline accepted")
	}
}
func TestIntrusionStartupNativeRuleRefusesUnknownCompleteReplies(t *testing.T) {
	p := intrusionStartupProtectionFixture(t, intrusionStartupProtectionFixtureRows())
	original := intrusionStartupNativeKernelFixture(t, p, 0, 0, 0, 0)
	for _, kind := range []string{"short", "length", "type", "no-append", "interrupted", "seq", "port", "family", "version", "generation", "zero-generation", "zero-seq", "zero-port", "extra-field", "duplicate", "bad-chain", "row-order", "unknown-name", "extra-expression", "unknown-attr-flags", "nonzero-padding"} {
		t.Run(kind, func(t *testing.T) {
			m := bytes.Clone(original)
			index := 0
			g, s, port := uint32(7), uint32(100), uint32(200)
			switch kind {
			case "short":
				m = m[:19]
			case "length":
				m[0]++
			case "type":
				m[4]++
			case "no-append":
				binary.NativeEndian.PutUint16(m[6:], unix.NLM_F_MULTI)
			case "interrupted":
				binary.NativeEndian.PutUint16(m[6:], unix.NLM_F_MULTI|unix.NLM_F_APPEND|unix.NLM_F_DUMP_INTR)
			case "seq":
				m[8]++
			case "port":
				m[12]++
			case "family":
				m[16] = unix.AF_INET
			case "version":
				m[17] = 1
			case "generation":
				m[19]++
			case "zero-generation":
				g = 0
			case "zero-seq":
				s = 0
			case "zero-port":
				port = 0
			case "extra-field":
				m = append(m, intrusionNftAttr(7, []byte("extra"))...)
				binary.NativeEndian.PutUint32(m, uint32(len(m)))
			case "duplicate":
				m = append(m, intrusionNftAttr(1, intrusionStartupZ(p.Table))...)
				binary.NativeEndian.PutUint32(m, uint32(len(m)))
			case "bad-chain":
				at := bytes.Index(m, []byte("input\x00"))
				m[at] = 'o'
			case "row-order":
				index = 1
			case "unknown-name":
				at := bytes.Index(m, []byte("byteorder\x00"))
				m[at] = 'x'
			case "extra-expression":
				at := bytes.Index(m, []byte("reject\x00"))
				m[at] = 'x'
			case "unknown-attr-flags":
				binary.NativeEndian.PutUint16(m[22:], uint16(1|unix.NLA_F_NET_BYTEORDER))
			case "nonzero-padding":
				m[20+4+len(intrusionStartupZ(p.Table))] = 1
			}
			if _, e := intrusionStartupNativeRuleDecode(m, p, index, 0, g, s, port); e == nil {
				t.Fatal("unknown/partial reply accepted")
			}
		})
	}
}
func TestIntrusionStartupNativeDumpEndStrictBoundaries(t *testing.T) {
	original := intrusionNftMessage(unix.NLMSG_DONE, unix.NLM_F_MULTI, 100, 200, 0, 0, nil)
	if e := intrusionStartupRuleDumpDone(original, 100, 200, 2, 2, true); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"short", "length", "type", "interrupted", "seq", "port", "error", "missing", "extra", "not-last", "over-limit"} {
		t.Run(kind, func(t *testing.T) {
			m := bytes.Clone(original)
			want, got, last := 2, 2, true
			switch kind {
			case "short":
				m = m[:19]
			case "length":
				m[0]++
			case "type":
				m[4]++
			case "interrupted":
				m[6] |= unix.NLM_F_DUMP_INTR
			case "seq":
				m[8]++
			case "port":
				m[12]++
			case "error":
				m[16] = 1
			case "missing":
				got = 1
			case "extra":
				got = 3
			case "not-last":
				last = false
			case "over-limit":
				want, got = 513, 513
			}
			if intrusionStartupRuleDumpDone(m, 100, 200, want, got, last) == nil {
				t.Fatal("incomplete or interrupted dump accepted")
			}
		})
	}
}
