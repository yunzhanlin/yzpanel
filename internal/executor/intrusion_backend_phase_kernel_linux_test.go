//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func intrusionBackendTargetFixture() []map[string]any {
	p := intrusionManagedPolicy{Table: "f2b-table", Chain: "f2b-chain", IPv4Set: "addr-set-sshd", IPv6Set: "addr6-set-sshd"}
	out := []map[string]any{{"table": map[string]any{"family": "inet", "name": p.Table, "handle": 1}}, {"chain": map[string]any{"family": "inet", "table": p.Table, "name": p.Chain, "handle": 2, "type": "filter", "hook": "input", "prio": -1, "policy": "accept"}}}
	for i, row := range []struct{ name, family, typ, ip string }{{p.IPv4Set, "ip", "ipv4_addr", "127.0.0.3"}, {p.IPv6Set, "ip6", "ipv6_addr", "2001:db8::3"}} {
		out = append(out, map[string]any{"set": map[string]any{"family": "inet", "table": p.Table, "name": row.name, "handle": 3 + i*2, "type": row.typ, "elem": []string{row.ip}}})
		expr := []any{map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "tcp", "field": "dport"}}, "right": 2882}}, map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": row.family, "field": "saddr"}}, "right": "@" + row.name}}, map[string]any{"reject": map[string]any{"type": "icmpx", "expr": "port-unreachable"}}}
		out = append(out, map[string]any{"rule": map[string]any{"family": "inet", "table": p.Table, "chain": p.Chain, "handle": 4 + i*2, "expr": expr}})
	}
	return out
}

func intrusionBackendRetireSave(raw []byte) []byte {
	lines := []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.Contains(line, "f2b-sshd") {
			lines = append(lines, line)
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

func intrusionBackendRetireNft(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	var doc map[string][]map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		t.Fatal("fixture")
	}
	out := []map[string]any{}
	for _, object := range doc["nftables"] {
		keep := true
		for kind, item := range object {
			m, ok := item.(map[string]any)
			if !ok {
				t.Fatal("fixture type")
			}
			if kind == "chain" && m["name"] == "f2b-sshd" || kind == "rule" && m["chain"] == "f2b-sshd" {
				keep = false
			}
			if kind == "rule" {
				for _, e := range m["expr"].([]any) {
					if ref, ok := e.(map[string]any)["jump"].(map[string]any); ok && ref["target"] == "f2b-sshd" {
						keep = false
					}
				}
			}
		}
		if keep {
			out = append(out, object)
		}
	}
	return out
}

func TestIntrusionBackendPhaseKernelRequiresCoverageBeforeOldRetirement(t *testing.T) {
	_, _, g := intrusionBackendGuardFixture(t)
	bans := []netip.Addr{netip.MustParseAddr("127.0.0.3"), netip.MustParseAddr("2001:db8::3")}
	if _, err := inspectIntrusionBackendPhaseKernel(g, g.Kernel.SaveIPv4, g.Kernel.SaveIPv6, g.Kernel.NftRuleset, g.Kernel.NftTables, bans, "staged"); err != nil {
		t.Fatal("staged known target absence rejected", err)
	}
	if _, err := inspectIntrusionBackendPhaseKernel(g, g.Kernel.SaveIPv4, g.Kernel.SaveIPv6, g.Kernel.NftRuleset, g.Kernel.NftTables, bans, "covered"); err == nil {
		t.Fatal("absent target authorized retirement")
	}
	var all, dir map[string][]map[string]any
	if json.Unmarshal(g.Kernel.NftRuleset, &all) != nil || json.Unmarshal(g.Kernel.NftTables, &dir) != nil {
		t.Fatal("fixture")
	}
	target := intrusionBackendTargetFixture()
	all["nftables"] = append(all["nftables"], target...)
	dir["nftables"] = append(dir["nftables"], target[0])
	full, directory := intrusionNftEncode(t, all), intrusionNftEncode(t, dir)
	for _, phase := range []string{"staged", "covered"} {
		out, err := inspectIntrusionBackendPhaseKernel(g, g.Kernel.SaveIPv4, g.Kernel.SaveIPv6, full, directory, bans, phase)
		if err != nil || !out.TargetPresent || !slices.Equal(out.TargetBans, bans) {
			t.Fatal(phase, out, err)
		}
	}
	oldRetired := intrusionBackendRetireNft(t, g.Kernel.NftRuleset)
	retired := intrusionNftEncode(t, map[string]any{"nftables": append(oldRetired, target...)})
	for _, phase := range []string{"retired", "persisted"} {
		out, err := inspectIntrusionBackendPhaseKernel(g, intrusionBackendRetireSave(g.Kernel.SaveIPv4), intrusionBackendRetireSave(g.Kernel.SaveIPv6), retired, directory, bans, phase)
		if err != nil || out.OldIPv4.ChainPresent || out.OldIPv6.ChainPresent || len(out.TargetBans) != 2 {
			t.Fatal(phase, out, err)
		}
		if _, err = inspectIntrusionBackendPhaseKernel(g, g.Kernel.SaveIPv4, g.Kernel.SaveIPv6, full, directory, bans, phase); err == nil {
			t.Fatal("old chain remains", phase)
		}
	}
}

func TestIntrusionBackendPhaseKernelRejectsMissingCoverageAndForeignPolicy(t *testing.T) {
	for _, kind := range []string{"only-v4", "expired-target-address", "target-other-chain", "target-other-set", "target-other-rule", "target-verdict", "directory-disagrees", "unowned-save", "unowned-nft", "target-no-table", "unknown-phase", "foreign-guard"} {
		t.Run(kind, func(t *testing.T) {
			_, _, g := intrusionBackendGuardFixture(t)
			bans := []netip.Addr{netip.MustParseAddr("127.0.0.3"), netip.MustParseAddr("2001:db8::3")}
			var doc, dir map[string][]map[string]any
			json.Unmarshal(g.Kernel.NftRuleset, &doc)
			json.Unmarshal(g.Kernel.NftTables, &dir)
			target := intrusionBackendTargetFixture()
			phase := "covered"
			save := bytes.Clone(g.Kernel.SaveIPv4)
			switch kind {
			case "only-v4":
				target = target[:4]
			case "expired-target-address":
				bans = bans[:1]
				// Keep the original guard unchanged. A stale target address is
				// rejected against a CURRENT list even if it was in that guard.
				p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = intrusionBackendTargetBans(intrusionNftEncode(t, map[string]any{"nftables": target}), p.TargetPolicy, bans); err == nil {
					t.Fatal("expired historical target address accepted")
				}
				return
			case "target-other-chain":
				target[1]["chain"].(map[string]any)["name"] = "foreign"
			case "target-other-set":
				target[2]["set"].(map[string]any)["name"] = "foreign"
			case "target-other-rule":
				target[3]["rule"].(map[string]any)["chain"] = "foreign"
			case "target-verdict":
				target[3]["rule"].(map[string]any)["expr"].([]any)[2] = map[string]any{"accept": nil}
			case "unowned-save":
				save = bytes.Replace(save, []byte(":INPUT ACCEPT"), []byte(":INPUT DROP"), 1)
			case "unowned-nft":
				doc["nftables"][1]["table"].(map[string]any)["comment"] = "later administrator policy"
			case "target-no-table":
				target = target[1:]
			case "unknown-phase":
				phase = "committed"
			case "foreign-guard":
				g.Attempt = g.ID
			}
			doc["nftables"] = append(doc["nftables"], target...)
			if kind != "directory-disagrees" {
				dir["nftables"] = append(dir["nftables"], intrusionBackendTargetFixture()[0])
			}
			if kind == "only-v4" {
				out, err := inspectIntrusionBackendPhaseKernel(g, save, g.Kernel.SaveIPv6, intrusionNftEncode(t, doc), intrusionNftEncode(t, dir), bans, "staged")
				if err != nil || len(out.TargetBans) != 1 {
					t.Fatal("valid partial stage was rejected", err)
				}
			}
			if _, err := inspectIntrusionBackendPhaseKernel(g, save, g.Kernel.SaveIPv6, intrusionNftEncode(t, doc), intrusionNftEncode(t, dir), bans, phase); err == nil {
				t.Fatal("foreign/incomplete policy accepted")
			}
		})
	}
}
