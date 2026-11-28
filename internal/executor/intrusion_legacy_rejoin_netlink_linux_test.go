//go:build linux

package executor

import (
	"bytes"
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func TestIntrusionLegacyRejoinClosedRuleWire(t *testing.T) {
	refs := []intrusionLegacyRuleRemoval{{"ip", "127.0.0.3", 6, 5}, {"ip6", "2001:db8::3", 6, 5}}
	b, requests, e := intrusionNftLegacyRuleDeleteBatch(7, refs, 100, 200)
	if e != nil {
		t.Fatal(e)
	}
	messages, e := intrusionNftSplit(b, 200)
	if e != nil || len(messages) != 4 || len(requests) != 4 {
		t.Fatal(e)
	}
	if !bytes.Equal(messages[0][20:], intrusionNftAttr(1, []byte{0, 0, 0, 7})) || binary.BigEndian.Uint16(messages[0][18:]) != 10 {
		t.Fatal("no original generation")
	}
	for i, family := range []byte{unix.AF_INET, unix.AF_INET6} {
		m := messages[i+1]
		attrs := append(intrusionNftAttr(1, []byte("filter\x00")), intrusionNftAttr(2, []byte("f2b-sshd\x00"))...)
		attrs = append(attrs, intrusionNftAttr(3, []byte{0, 0, 0, 0, 0, 0, 0, 6})...)
		if binary.NativeEndian.Uint16(m[4:]) != 10<<8|8 || m[16] != family || !bytes.Equal(m[20:], attrs) {
			t.Fatal("not closed DELRULE on fixed legacy chain", i)
		}
	}
}

func TestIntrusionLegacyRejoinClosedRuleRefusal(t *testing.T) {
	for _, kind := range []string{"empty", "family", "mapped", "zone", "address-family", "zero-handle", "zero-retain", "same-retain", "large-handle", "duplicate-delete", "delete-last-protection", "two-retains-for-IP", "one-retain-two-IPs", "zero-gen", "end-gen", "zero-seq", "seq-overflow", "zero-port"} {
		t.Run(kind, func(t *testing.T) {
			r := []intrusionLegacyRuleRemoval{{"ip", "127.0.0.3", 6, 5}}
			gen, seq, port := uint32(7), uint32(100), uint32(200)
			switch kind {
			case "empty":
				r = nil
			case "family":
				r[0].Family = "inet"
			case "mapped":
				r[0].Address = "::ffff:127.0.0.3"
			case "zone":
				r[0].Address = "fe80::1%lo"
			case "address-family":
				r[0].Address = "2001:db8::3"
			case "zero-handle":
				r[0].Handle = 0
			case "zero-retain":
				r[0].Retain = 0
			case "same-retain":
				r[0].Retain = 6
			case "large-handle":
				r[0].Handle = 1 << 53
			case "duplicate-delete":
				r = append(r, r[0])
			case "delete-last-protection":
				r = append(r, intrusionLegacyRuleRemoval{"ip", "127.0.0.4", 5, 8})
			case "two-retains-for-IP":
				r = append(r, intrusionLegacyRuleRemoval{"ip", "127.0.0.3", 7, 8})
			case "one-retain-two-IPs":
				r = append(r, intrusionLegacyRuleRemoval{"ip", "127.0.0.4", 7, 5})
			case "zero-gen":
				gen = 0
			case "end-gen":
				gen = ^uint32(0)
			case "zero-seq":
				seq = 0
			case "seq-overflow":
				seq = ^uint32(0) - 2
			case "zero-port":
				port = 0
			}
			if _, _, e := intrusionNftLegacyRuleDeleteBatch(gen, r, seq, port); e == nil {
				t.Fatal("unsafe rule deletion model", kind)
			}
		})
	}
}

func TestIntrusionLegacyRejoinBatchBoundAndLegacyReceiveUnchanged(t *testing.T) {
	refs := make([]intrusionLegacyRuleRemoval, intrusionLegacyDuplicateLimit)
	for i := range refs {
		refs[i] = intrusionLegacyRuleRemoval{"ip", "127.0.0.3", uint64(i + 1), 20000}
	}
	b, requests, e := intrusionNftLegacyRuleDeleteBatch(7, refs, 100, 200)
	if e != nil || len(b) > 64<<10 || len(requests) != intrusionLegacyDuplicateLimit+2 {
		t.Fatal("bounded atomic batch", len(b), e)
	}
	if messages, e := intrusionNftSplitLimited(b, 200, intrusionLegacyDuplicateLimit+2); e != nil || len(messages) != intrusionLegacyDuplicateLimit+2 {
		t.Fatal("bounded new rule protocol", e)
	}
	if _, _, e := intrusionNftLegacyRuleDeleteBatch(7, append(refs, intrusionLegacyRuleRemoval{"ip", "127.0.0.3", 1100, 20000}), 100, 200); e == nil {
		t.Fatal("unbounded rule batch")
	}
	frames := bytes.Repeat(intrusionNftMessage(1, 0, 2, 3, 0, 0, nil), 33)
	if _, e := intrusionNftSplit(frames, 3); e == nil {
		t.Fatal("original 32-frame receive contract widened")
	}
	if _, e := intrusionNftSplitLimited(frames, 3, 33); e != nil {
		t.Fatal(e)
	}
	for _, limit := range []int{0, -1, intrusionLegacyDuplicateLimit + 3} {
		if _, e := intrusionNftSplitLimited(frames, 3, limit); e == nil {
			t.Fatal("unknown protocol receive budget")
		}
	}
}
