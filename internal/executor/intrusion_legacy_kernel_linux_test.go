//go:build linux

package executor

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Original private Debian12 tool outputs. IPv4 came from five real SSH
// failures; IPv6 was an explicit QA kernel probe, not an SSH login journey.
//
//go:embed testdata/intrusion-legacy-kernel-bookworm-ipv4.txt
var intrusionLegacySave4 []byte

//go:embed testdata/intrusion-legacy-kernel-bookworm-ipv6.txt
var intrusionLegacySave6 []byte

// Original full nft output retained from the first native refusal. SAVE's
// empty default FORWARD/OUTPUT declarations are absent in this actual kernel.
//
//go:embed testdata/intrusion-legacy-ruleset-bookworm.json
var intrusionLegacyActualRuleset []byte

func intrusionLegacyKernelBans() []netip.Addr {
	return []netip.Addr{netip.MustParseAddr("127.0.0.3"), netip.MustParseAddr("2001:db8::3")}
}

func TestIntrusionLegacyKernelChecksActualSaveAndRetainsUnownedPolicy(t *testing.T) {
	for _, family := range []string{"ip", "ip6"} {
		raw := intrusionLegacySave4
		if family == "ip6" {
			raw = intrusionLegacySave6
		}
		scope, err := inspectIntrusionLegacySave(raw, family, []int{2882}, intrusionLegacyKernelBans(), "active")
		if err != nil || !scope.ChainPresent || len(scope.CurrentBans) != 1 {
			t.Fatal(scope, err)
		}
		withCounters := bytes.ReplaceAll(raw, []byte("[0:0]"), []byte("[92:18446744073709551615]"))
		changed, err := inspectIntrusionLegacySave(withCounters, family, []int{2882}, intrusionLegacyKernelBans(), "active")
		if err != nil || scope.PolicySHA256 != changed.PolicySHA256 {
			t.Fatal("policy changed with packet counters", err)
		}
		retired := []byte{}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, ":f2b-sshd ") || strings.HasPrefix(line, "-A f2b-sshd ") || strings.HasSuffix(line, "-j f2b-sshd") {
				continue
			}
			retired = append(retired, []byte(line+"\n")...)
		}
		retired = bytes.TrimSuffix(retired, []byte("\n"))
		gone, err := inspectIntrusionLegacySave(retired, family, []int{2882}, intrusionLegacyKernelBans(), "retired")
		if err != nil || gone.ChainPresent || gone.UnownedSHA256 != scope.UnownedSHA256 {
			t.Fatal("retirement comparison lost other policy", err)
		}
		if _, err = inspectIntrusionLegacySave(retired, family, []int{2882}, intrusionLegacyKernelBans(), "active"); err == nil {
			t.Fatal("absence accepted as current ban coverage")
		}
		foreign := bytes.Replace(raw, []byte("-A f2b-sshd -j RETURN"), []byte("-A FORWARD -m comment --comment \"keep spaces and \\\"quotes\\\" $(never_execute)\" -j ACCEPT\n-A f2b-sshd -j RETURN"), 1)
		kept, err := inspectIntrusionLegacySave(foreign, family, []int{2882}, intrusionLegacyKernelBans(), "active")
		if err != nil || kept.UnownedSHA256 == scope.UnownedSHA256 {
			t.Fatal("unowned quoted policy was ignored", err)
		}
	}
	empty, err := inspectIntrusionLegacySave(nil, "ip6", []int{2882}, []netip.Addr{}, "active")
	if err != nil || empty.State != "deferred" || empty.ChainPresent {
		t.Fatal("known empty family not distinguished", err)
	}
}

func TestIntrusionLegacyKernelRejectsPartialCustomOrBypassedProtection(t *testing.T) {
	base := string(intrusionLegacySave4)
	for name, raw := range map[string]string{
		"truncated":        strings.Replace(base, "COMMIT\n", "", 1),
		"wrong-backend":    strings.Replace(base, "(nf_tables)", "(legacy)", 1),
		"missing-IP":       strings.Replace(base, "-A f2b-sshd -s 127.0.0.3/32 -j REJECT --reject-with icmp-port-unreachable\n", "", 1),
		"subnet":           strings.Replace(base, "127.0.0.3/32", "127.0.0.0/24", 1),
		"unknown-IP":       strings.Replace(base, "127.0.0.3/32", "127.0.0.4/32", 1),
		"wrong-port":       strings.Replace(base, "--dports 2882", "--dports 22", 1),
		"bypass":           strings.Replace(base, "-A INPUT -p tcp", "-A INPUT -j ACCEPT\n-A INPUT -p tcp", 1),
		"second-reference": strings.Replace(base, "COMMIT", "-A FORWARD -j f2b-sshd\nCOMMIT", 1),
		"missing-return":   strings.Replace(base, "-A f2b-sshd -j RETURN\n", "", 1),
		"extra-verdict":    strings.Replace(base, "-j RETURN", "-j ACCEPT", 1),
		"reject-kind":      strings.Replace(base, "icmp-port-unreachable", "icmp-host-prohibited", 1),
		"duplicate-IP":     strings.Replace(base, "-A f2b-sshd -j RETURN", "-A f2b-sshd -s 127.0.0.3/32 -j REJECT --reject-with icmp-port-unreachable\n-A f2b-sshd -j RETURN", 1),
		"empty-middle":     strings.Replace(base, "*filter\n", "*filter\n\n", 1),
		"unknown-comment":  base + "# unknown transport warning\n",
		"NUL":              base + "\x00",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := inspectIntrusionLegacySave([]byte(raw), "ip", []int{2882}, intrusionLegacyKernelBans(), "active"); err == nil {
				t.Fatal("partial/foreign policy accepted")
			}
		})
	}
	if _, err := inspectIntrusionLegacySave(intrusionLegacySave4, "ip", []int{2882}, nil, "active"); err == nil {
		t.Fatal("unknown bans treated as empty")
	}
	if _, err := inspectIntrusionLegacySave(intrusionLegacySave4, "ip", []int{2882}, intrusionLegacyKernelBans(), "anything"); err == nil {
		t.Fatal("unknown state accepted")
	}
}

// Synthetic JSON pairing for adversarial checks, not native ruleset evidence.
func intrusionLegacyRulesetFixture(t *testing.T) []byte {
	t.Helper()
	objects := []any{map[string]any{"metainfo": map[string]any{"version": "1.0.6", "release_name": "fixture", "json_schema_version": 1}}}
	for _, family := range []string{"ip", "ip6"} {
		base := map[string]any{"family": family, "name": "filter", "handle": 1}
		objects = append(objects, map[string]any{"table": base})
		for i, name := range []string{"INPUT", "FORWARD", "OUTPUT", "f2b-sshd"} {
			chain := map[string]any{"family": family, "table": "filter", "name": name, "handle": i + 1}
			if i < 3 {
				chain["type"] = "filter"
				chain["hook"] = strings.ToLower(name)
				chain["prio"] = 0
				chain["policy"] = "accept"
			}
			objects = append(objects, map[string]any{"chain": chain})
		}
		counter := func() map[string]any { return map[string]any{"counter": map[string]any{"packets": 0, "bytes": 0}} }
		objects = append(objects, map[string]any{"rule": map[string]any{"family": family, "table": "filter", "chain": "INPUT", "handle": 5, "expr": []any{map[string]any{"xt": map[string]any{"type": "match", "name": "multiport"}}, counter(), map[string]any{"jump": map[string]any{"target": "f2b-sshd"}}}}})
		ip := "127.0.0.3"
		if family == "ip6" {
			ip = "2001:db8::3"
		}
		objects = append(objects, map[string]any{"rule": map[string]any{"family": family, "table": "filter", "chain": "f2b-sshd", "handle": 6, "expr": []any{map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": family, "field": "saddr"}}, "right": ip}}, counter(), map[string]any{"xt": map[string]any{"type": "target", "name": "REJECT"}}}}})
		objects = append(objects, map[string]any{"rule": map[string]any{"family": family, "table": "filter", "chain": "f2b-sshd", "handle": 7, "expr": []any{counter(), map[string]any{"return": nil}}}})
	}
	raw, err := json.Marshal(map[string]any{"nftables": objects})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestIntrusionLegacyKernelPairsCompleteNftAndSaveWithoutIgnoringPolicy(t *testing.T) {
	v4, err := inspectIntrusionLegacySave(intrusionLegacySave4, "ip", []int{2882}, intrusionLegacyKernelBans(), "active")
	if err != nil {
		t.Fatal(err)
	}
	v6, err := inspectIntrusionLegacySave(intrusionLegacySave6, "ip6", []int{2882}, intrusionLegacyKernelBans(), "active")
	if err != nil {
		t.Fatal(err)
	}
	raw := intrusionLegacyRulesetFixture(t)
	identity, err := intrusionBackendRulesetIdentity(raw, "f2b-table", v4, v6)
	if err != nil {
		t.Fatal(err)
	}
	counters := bytes.ReplaceAll(raw, []byte(`"packets":0`), []byte(`"packets":18`))
	other, err := intrusionBackendRulesetIdentity(counters, "f2b-table", v4, v6)
	if err != nil || identity != other {
		t.Fatal("counter drift changed static identity", err)
	}
	for name, change := range map[string]func(map[string][]map[string]any){
		"missing-chain": func(d map[string][]map[string]any) { d["nftables"] = append(d["nftables"][:2], d["nftables"][3:]...) },
		"wrong-hook":    func(d map[string][]map[string]any) { d["nftables"][2]["chain"].(map[string]any)["hook"] = "forward" },
		"wrong-IP": func(d map[string][]map[string]any) {
			d["nftables"][7]["rule"].(map[string]any)["expr"].([]any)[0].(map[string]any)["match"].(map[string]any)["right"] = "127.0.0.4"
		},
		"extra-owned-metadata": func(d map[string][]map[string]any) { d["nftables"][7]["rule"].(map[string]any)["comment"] = "admin" },
		"unknown-object": func(d map[string][]map[string]any) {
			d["nftables"] = append(d["nftables"], map[string]any{"unknown": map[string]any{}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			var d map[string][]map[string]any
			if json.Unmarshal(raw, &d) != nil {
				t.Fatal("fixture")
			}
			change(d)
			bad, _ := json.Marshal(d)
			if _, err := intrusionBackendRulesetIdentity(bad, "f2b-table", v4, v6); err == nil {
				t.Fatal("incomplete/foreign nft accepted")
			}
		})
	}
	if !slices.Equal(v4.CurrentBans, []string{"127.0.0.3"}) || !slices.Equal(v6.CurrentBans, []string{"2001:db8::3"}) {
		t.Fatal("family scopes mixed")
	}
	empty4, err := inspectIntrusionLegacySave(nil, "ip", []int{2882}, []netip.Addr{}, "active")
	if err != nil {
		t.Fatal(err)
	}
	empty6, err := inspectIntrusionLegacySave(nil, "ip6", []int{2882}, []netip.Addr{}, "active")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = intrusionBackendRulesetIdentity([]byte(`{"nftables":[]}`), "f2b-table", empty4, empty6); err != nil {
		t.Fatal("known empty complete ruleset rejected", err)
	}
	if _, err = intrusionBackendRulesetIdentity([]byte(`{"nftables":[]}`), "f2b-table", v4, v6); err == nil {
		t.Fatal("empty ruleset concealed live bans")
	}
	if _, err = intrusionBackendRulesetIdentity(intrusionLegacyActualRuleset, "f2b-table", v4, v6); err != nil {
		t.Fatal("actual implicit empty default chains misclassified", err)
	}
	for _, kind := range []string{"DROP", "nonzero-counter", "rules", "custom-name"} {
		t.Run("implicit-"+kind, func(t *testing.T) {
			copy := v4
			raw, _ := json.Marshal(v4)
			if json.Unmarshal(raw, &copy) != nil {
				t.Fatal("clone")
			}
			switch kind {
			case "DROP":
				copy.ChainPolicies["filter:FORWARD"] = "DROP"
			case "nonzero-counter":
				copy.ChainCounters["filter:FORWARD"] = [2]uint64{1, 60}
			case "rules":
				copy.RuleCounts["filter:FORWARD"] = 1
			case "custom-name":
				copy.ChainPolicies["filter:custom"] = "ACCEPT"
				copy.RuleCounts["filter:custom"] = 0
				copy.ChainCounters["filter:custom"] = [2]uint64{}
			}
			if _, err := intrusionBackendRulesetIdentity(intrusionLegacyActualRuleset, "f2b-table", copy, v6); err == nil {
				t.Fatal("non-default absence accepted")
			}
		})
	}
}
