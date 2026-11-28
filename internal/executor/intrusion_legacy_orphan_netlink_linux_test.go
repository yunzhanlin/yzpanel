//go:build linux

package executor

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"golang.org/x/sys/unix"
	"testing"
)

func TestIntrusionLegacyRetirementClosedWireAndDuplicateProtection(t *testing.T) {
	original, k, current := intrusionOrphanPlanFixture(t)
	model, p, e := planIntrusionLegacyOrphanRetirement(original, k, current.SSHPorts, current.Timing, "f2b-table")
	if e != nil {
		t.Fatal(e)
	}
	b, requests, e := intrusionNftLegacyRetirementDeleteBatch(29, *p, model.Removals, 100, 200)
	if e != nil {
		t.Fatal(e)
	}
	messages, e := intrusionNftSplit(b, 200)
	if e != nil || len(messages) != 4 || len(requests) != 4 {
		t.Fatal("one bounded transaction", e)
	}
	if binary.BigEndian.Uint32(messages[0][24:]) != 29 {
		t.Fatal("original generation missing")
	}
	for i, family := range []byte{unix.AF_INET, unix.AF_INET6} {
		m := messages[i+1]
		attrs := append(intrusionNftAttr(1, []byte("filter\x00")), intrusionNftAttr(2, []byte("f2b-sshd\x00"))...)
		handle := make([]byte, 8)
		binary.BigEndian.PutUint64(handle, 6)
		attrs = append(attrs, intrusionNftAttr(3, handle)...)
		if m[16] != family || binary.NativeEndian.Uint16(m[4:]) != 10<<8|8 || !bytes.Equal(m[20:], attrs) {
			t.Fatal("not exact fixed-chain rule handle", i)
		}
	}
	if intrusionLegacyRemovalSetValid([]intrusionLegacyRuleRemoval{{"ip", "127.0.0.3", 6, 0}}) {
		t.Fatal("existing duplicate keep-last weakened")
	}
}
func TestIntrusionLegacyRetirementWireRefusesOverlapAndUnknown(t *testing.T) {
	for _, kind := range []string{"format", "origin-hash", "origin-directory", "empty", "family", "mapped", "zero-rule", "zero-table", "zero-chain", "large-handle", "rule-hash", "same-address", "same-handle", "scope-changed", "noncanonical-order", "overlap-address", "overlap-delete", "overlap-retain", "bad-duplicate-retain", "zero-gen", "end-gen", "zero-seq", "seq-overflow", "zero-port"} {
		t.Run(kind, func(t *testing.T) {
			original, k, current := intrusionOrphanPlanFixture(t)
			_, p, e := planIntrusionLegacyOrphanRetirement(original, k, current.SSHPorts, current.Timing, "f2b-table")
			if e != nil {
				t.Fatal(e)
			}
			gen, seq, port := uint32(29), uint32(100), uint32(200)
			duplicates := []intrusionLegacyRuleRemoval{}
			switch kind {
			case "format":
				p.Format = 0
			case "origin-hash":
				p.OriginalRulesetSHA256 = ""
			case "origin-directory":
				p.OriginalDirectorySHA256 = ""
			case "empty":
				p.Removals = nil
			case "family":
				p.Removals[0].Family = "inet"
			case "mapped":
				p.Removals[0].Address = "::ffff:127.0.0.3"
			case "zero-rule":
				p.Removals[0].Handle = 0
			case "zero-table":
				p.Removals[0].TableHandle = 0
			case "zero-chain":
				p.Removals[0].ChainHandle = 0
			case "large-handle":
				p.Removals[0].Handle = 1 << 53
			case "rule-hash":
				p.Removals[0].OriginalRuleSHA256 = ""
			case "same-address":
				r := p.Removals[0]
				r.Handle++
				p.Removals = append(p.Removals[:1], r)
			case "same-handle":
				p.Removals = append(p.Removals[:1], p.Removals[0])
			case "scope-changed":
				r := p.Removals[0]
				r.Handle++
				r.Address = "127.0.0.4"
				r.TableHandle++
				p.Removals = append(p.Removals[:1], r)
			case "noncanonical-order":
				p.Removals[0], p.Removals[1] = p.Removals[1], p.Removals[0]
			case "overlap-address":
				duplicates = append(duplicates, intrusionLegacyRuleRemoval{"ip", "127.0.0.3", 99, 98})
			case "overlap-delete":
				duplicates = append(duplicates, intrusionLegacyRuleRemoval{"ip", "127.0.0.4", 6, 98})
			case "overlap-retain":
				duplicates = append(duplicates, intrusionLegacyRuleRemoval{"ip", "127.0.0.4", 99, 6})
			case "bad-duplicate-retain":
				duplicates = append(duplicates, intrusionLegacyRuleRemoval{"ip", "127.0.0.4", 99, 0})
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
			if _, _, e := intrusionNftLegacyRetirementDeleteBatch(gen, *p, duplicates, seq, port); e == nil {
				t.Fatal("unproven typed wire", kind)
			}
		})
	}
}
func TestIntrusionLegacyRetirementSharedEncoderKeepsOriginalDuplicateBytes(t *testing.T) {
	refs := []intrusionLegacyRuleRemoval{{"ip", "127.0.0.3", 6, 5}, {"ip6", "2001:db8::3", 6, 5}}
	old, _, e := intrusionNftLegacyRuleDeleteBatch(7, refs, 100, 200)
	if e != nil {
		t.Fatal(e)
	}
	// Original complete request wire captured before the factoring, reconstructed
	// from its fixed UAPI contract independently of the shared helper.
	gen := make([]byte, 4)
	binary.BigEndian.PutUint32(gen, 7)
	want := intrusionNftMessage(0x10, unix.NLM_F_REQUEST, 100, 200, 0, 10, intrusionNftAttr(1, gen))
	for i, family := range []byte{unix.AF_INET, unix.AF_INET6} {
		handle := make([]byte, 8)
		binary.BigEndian.PutUint64(handle, 6)
		attrs := append(intrusionNftAttr(1, []byte("filter\x00")), intrusionNftAttr(2, []byte("f2b-sshd\x00"))...)
		attrs = append(attrs, intrusionNftAttr(3, handle)...)
		want = append(want, intrusionNftMessage(10<<8|8, unix.NLM_F_REQUEST|unix.NLM_F_ACK, 101+uint32(i), 200, family, 0, attrs)...)
	}
	want = append(want, intrusionNftMessage(0x11, unix.NLM_F_REQUEST, 103, 200, 0, 10, nil)...)
	if !bytes.Equal(old, want) {
		t.Fatal("original duplicate wire changed")
	}
	// Ensure malformed JSON or unknown numeric types never enter native metadata.
	var p intrusionLegacyOrphanPlan
	if json.Unmarshal([]byte(`{"format":1,"removals":[{"handle":-1}]}`), &p) == nil {
		t.Fatal("negative handle decoded")
	}
}
