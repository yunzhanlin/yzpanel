//go:build linux

package executor

import (
	"bytes"
	"embed"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

//go:embed testdata/intrusion-rejoin/*
var intrusionRejoinCapturedFixtures embed.FS

func intrusionRejoinPlanFixture(t *testing.T) (intrusionBackendKernelObservation, intrusionLiveBanWire) {
	t.Helper()
	read := func(leaf string) []byte {
		raw, e := intrusionRejoinCapturedFixtures.ReadFile("testdata/intrusion-rejoin/" + leaf)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	k := intrusionBackendKernelObservation{SaveIPv4: read("ipv4.save"), SaveIPv6: read("ipv6.save"), NftRuleset: read("ruleset.json"), NftTables: read("tables.json")}
	var wire intrusionLiveBanWire
	if e := json.Unmarshal(read("timing.json"), &wire); e != nil {
		t.Fatal(e)
	}
	return k, wire
}

func TestIntrusionLegacyRejoinSaveNeverProjectsOtherTables(t *testing.T) {
	line := "-A f2b-sshd -s 127.0.0.3/32 -j REJECT --reject-with icmp-port-unreachable\n"
	// Grammar-only fixture: even an identical string outside filter must be
	// retained verbatim, not silently disappear from foreign policy.
	raw := []byte("*nat\n" + line + line + "COMMIT\n*filter\n" + line + line + "COMMIT\n")
	ip := netip.MustParseAddr("127.0.0.3")
	out, counts, e := intrusionLegacyDuplicateSave(raw, "ip", []netip.Addr{ip})
	if e != nil || string(out) != "*nat\n"+line+line+"COMMIT\n*filter\n"+line+"COMMIT\n" || counts["ip:127.0.0.3"] != 2 {
		t.Fatal("foreign table changed", string(out), counts, e)
	}
}

func TestIntrusionLegacyRejoinPlanActualCapturedDuplicates(t *testing.T) {
	k, wire := intrusionRejoinPlanFixture(t)
	before, _ := json.Marshal(k)
	p, e := planIntrusionLegacyDuplicateRepair(k, []int{2882}, wire, "f2b-table")
	if e != nil {
		t.Fatal(e)
	}
	want := []intrusionLegacyRuleRemoval{{"ip", "127.0.0.3", 6, 5}, {"ip6", "2001:db8::3", 6, 5}}
	if !reflect.DeepEqual(p.Removals, want) || !intrusionBackendDigestValid(p.RulesetSHA256) || !intrusionBackendDigestValid(p.DirectorySHA256) {
		t.Fatal("not exact current removals retaining the old protective rules", p.Removals)
	}
	for _, family := range []struct {
		name string
		raw  []byte
	}{{"ip", k.SaveIPv4}, {"ip6", k.SaveIPv6}} {
		if strings.Count(string(family.raw), "-A f2b-sshd -s ") != 2 {
			t.Fatal("fixture lost original duplicate", family.name)
		}
	}
	if strings.Count(string(p.ProjectedIPv4), "-A f2b-sshd -s ") != 1 || strings.Count(string(p.ProjectedIPv6), "-A f2b-sshd -s ") != 1 {
		t.Fatal("model did not retain exactly one current protection")
	}
	after, _ := json.Marshal(k)
	if !bytes.Equal(before, after) {
		t.Fatal("pure model changed the original evidence")
	}
	projected := k
	projected.SaveIPv4, projected.SaveIPv6, projected.NftRuleset = p.ProjectedIPv4, p.ProjectedIPv6, p.ProjectedNft
	if _, e = planIntrusionLegacyDuplicateRepair(projected, []int{2882}, wire, "f2b-table"); e == nil {
		t.Fatal("already unique rules granted a new deletion model")
	}
}

func TestIntrusionLegacyRejoinPlanRefusesUnprovenDifferences(t *testing.T) {
	for _, kind := range []string{"wrong-target", "no-tickets", "bad-current-start", "bad-port", "SAVE-foreign", "SAVE-extra-metadata", "SAVE-missing-return", "SAVE-return-first", "SAVE-count-disagreement", "nft-handle-reused", "nft-zero-handle", "nft-unknown-extra", "nft-both-unknown", "nft-other-verdict", "nft-counter-missing", "nft-counter-unknown", "nft-foreign-address", "nft-source-fields", "nft-trailing", "directory-target-present"} {
		t.Run(kind, func(t *testing.T) {
			k, wire := intrusionRejoinPlanFixture(t)
			ports, target := []int{2882}, "f2b-table"
			var doc map[string][]map[string]json.RawMessage
			if json.Unmarshal(k.NftRuleset, &doc) != nil {
				t.Fatal("fixture")
			}
			switch kind {
			case "wrong-target":
				target = "admin-table"
			case "no-tickets":
				wire.Bans = nil
			case "bad-current-start":
				wire.ProcessStart = "01"
			case "bad-port":
				ports = []int{22}
			case "SAVE-foreign":
				k.SaveIPv4 = bytes.Replace(k.SaveIPv4, []byte("127.0.0.3/32"), []byte("127.0.0.4/32"), 1)
			case "SAVE-extra-metadata":
				k.SaveIPv4 = bytes.Replace(k.SaveIPv4, []byte("-s 127.0.0.3/32 -j"), []byte("-s 127.0.0.3/32 -m comment --comment x -j"), 1)
			case "SAVE-missing-return":
				k.SaveIPv4 = bytes.Replace(k.SaveIPv4, []byte("-A f2b-sshd -j RETURN\n"), nil, 1)
			case "SAVE-return-first":
				k.SaveIPv4 = bytes.Replace(k.SaveIPv4, []byte("-A f2b-sshd -s"), []byte("-A f2b-sshd -j RETURN\n-A f2b-sshd -s"), 1)
			case "SAVE-count-disagreement":
				k.SaveIPv4 = bytes.Replace(k.SaveIPv4, []byte("-A f2b-sshd -s 127.0.0.3/32 -j REJECT --reject-with icmp-port-unreachable\n"), nil, 1)
			case "nft-trailing":
				k.NftRuleset = append(k.NftRuleset, []byte("{}")...)
			case "directory-target-present":
				k.NftTables = []byte(`{"nftables":[{"metainfo":{"version":"1.0.6","release_name":"probe","json_schema_version":1}},{"table":{"family":"inet","name":"f2b-table","handle":99}}]}`)
			default:
				for i, object := range doc["nftables"] {
					if object["rule"] == nil {
						continue
					}
					rule, e := intrusionDuplicateNftItem(object["rule"])
					if e != nil || rule["family"] != "ip" || rule["chain"] != "f2b-sshd" {
						continue
					}
					handle := rule["handle"].(json.Number)
					if handle != "6" && (kind != "nft-both-unknown" || handle != "5") {
						continue
					}
					expr := rule["expr"].([]any)
					switch kind {
					case "nft-handle-reused":
						rule["handle"] = json.Number("5")
					case "nft-zero-handle":
						rule["handle"] = json.Number("0")
					case "nft-unknown-extra", "nft-both-unknown":
						rule["comment"] = "unknown"
					case "nft-other-verdict":
						expr[2] = map[string]any{"drop": nil}
					case "nft-counter-missing":
						expr[1] = map[string]any{"counter": map[string]any{"packets": json.Number("0")}}
					case "nft-counter-unknown":
						expr[1] = map[string]any{"counter": map[string]any{"packets": json.Number("0"), "bytes": json.Number("0"), "extra": true}}
					case "nft-foreign-address":
						expr[0].(map[string]any)["match"].(map[string]any)["right"] = "127.0.0.4"
					case "nft-source-fields":
						expr[0].(map[string]any)["match"].(map[string]any)["extra"] = true
					}
					encoded, _ := json.Marshal(rule)
					doc["nftables"][i]["rule"] = encoded
				}
				k.NftRuleset, _ = json.Marshal(doc)
			}
			if _, e := planIntrusionLegacyDuplicateRepair(k, ports, wire, target); e == nil {
				t.Fatal("unproven or foreign behavior was projected out", kind)
			}
		})
	}
}
