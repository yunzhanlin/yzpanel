//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func intrusionOrphanPlanFixture(t *testing.T) (intrusionBackendKernelObservation, intrusionBackendKernelObservation, intrusionBackendObservation) {
	t.Helper()
	read := func(n string) []byte {
		b, e := intrusionCurrentOrphanFixtures.ReadFile("testdata/intrusion-current-orphans/" + n)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	var original intrusionBackendKernelObservation
	var current intrusionBackendObservation
	if json.Unmarshal(read("original-kernel.json"), &original) != nil || json.Unmarshal(read("current.json"), &current) != nil {
		t.Fatal("captured original and complete current fixture")
	}
	k := intrusionBackendKernelObservation{SaveIPv4: read("ipv4.save"), SaveIPv6: read("ipv6.save"), NftRuleset: read("ruleset.json"), NftTables: read("tables.json")}
	return original, k, current
}

func TestIntrusionLegacyOrphanCapturedOriginalAndCurrentEmpty(t *testing.T) {
	original, k, current := intrusionOrphanPlanFixture(t)
	before, _ := json.Marshal([]intrusionBackendKernelObservation{original, k})
	model, p, e := planIntrusionLegacyOrphanRetirement(original, k, current.SSHPorts, current.Timing, "f2b-table")
	if e != nil {
		t.Fatal(e)
	}
	if len(p.Removals) != 2 || len(model.Removals) != 0 || !intrusionLegacyRetirementSetValid(*p, model.Removals) {
		t.Fatal("actual orphan model not closed", p)
	}
	for i, family := range []string{"ip", "ip6"} {
		r := p.Removals[i]
		if r.Family != family || r.Handle != 6 || r.ChainHandle != 1 || r.TableHandle != uint64(i+2) {
			t.Fatal("original handles not bound", r)
		}
	}
	if strings.Contains(string(model.ProjectedIPv4), "-A f2b-sshd -s ") || strings.Contains(string(model.ProjectedIPv6), "-A f2b-sshd -s ") {
		t.Fatal("orphan projection incomplete")
	}
	after, _ := json.Marshal([]intrusionBackendKernelObservation{original, k})
	if !bytes.Equal(before, after) {
		t.Fatal("planner changed original current or origin bytes")
	}
	clean := k
	clean.SaveIPv4, clean.SaveIPv6, clean.NftRuleset = model.ProjectedIPv4, model.ProjectedIPv6, model.ProjectedNft
	if _, _, e = planIntrusionLegacyOrphanRetirement(original, clean, current.SSHPorts, current.Timing, "f2b-table"); e == nil {
		t.Fatal("already absent orphan granted a second deletion model")
	}
	if _, op, e := intrusionRejoinModel(intrusionRejoinImageOf(clean), current, "f2b-table"); e != nil || op != "acknowledge-current-unique" {
		t.Fatal("pure projection does not qualify strict current", op, e)
	}
}

func TestIntrusionLegacyOrphanPreservesCurrentAndCombinesDuplicates(t *testing.T) {
	for _, mode := range []string{"one-current", "both-current", "mixed-current-duplicates"} {
		t.Run(mode, func(t *testing.T) {
			original, k, current := intrusionOrphanPlanFixture(t)
			for _, line := range original.CurrentTiming.Bans {
				if strings.HasPrefix(line, "127.0.0.3 ") {
					current.Timing.Bans = append(current.Timing.Bans, line)
				}
			}
			if mode == "both-current" {
				current.Timing.Bans = append([]string{}, original.CurrentTiming.Bans...)
			}
			if mode == "mixed-current-duplicates" {
				k.SaveIPv4 = bytes.Replace(k.SaveIPv4, []byte("-A f2b-sshd -s 127.0.0.3/32 -j REJECT --reject-with icmp-port-unreachable\n"), []byte(strings.Repeat("-A f2b-sshd -s 127.0.0.3/32 -j REJECT --reject-with icmp-port-unreachable\n", 2)), 1)
				var doc map[string][]map[string]json.RawMessage
				json.Unmarshal(k.NftRuleset, &doc)
				items := []map[string]json.RawMessage{}
				for _, x := range doc["nftables"] {
					if x["rule"] != nil {
						r, e := intrusionDuplicateNftItem(x["rule"])
						if e != nil {
							t.Fatal(e)
						}
						if r["family"] == "ip" && r["chain"] == "f2b-sshd" && r["handle"] == json.Number("6") {
							r["handle"] = json.Number("99")
							b, _ := json.Marshal(r)
							items = append(items, map[string]json.RawMessage{"rule": b})
						}
					}
					items = append(items, x)
				}
				doc["nftables"] = items
				k.NftRuleset, _ = json.Marshal(doc)
			}
			model, p, e := planIntrusionLegacyOrphanRetirement(original, k, current.SSHPorts, current.Timing, "f2b-table")
			if mode == "both-current" {
				if e == nil {
					t.Fatal("current protection became orphan")
				}
				return
			}
			if e != nil || len(p.Removals) != 1 || p.Removals[0].Family != "ip6" {
				t.Fatal("current IPv4 protection removed", p, e)
			}
			want := 0
			if mode == "mixed-current-duplicates" {
				want = 1
			}
			if len(model.Removals) != want {
				t.Fatal("mixed duplicate count", model.Removals)
			}
			if want == 1 && (model.Removals[0].Handle != 99 || model.Removals[0].Retain != 6) {
				t.Fatal("duplicate last keeper changed", model.Removals)
			}
			if len(model.IPv4.CurrentBans) != 1 || model.IPv4.CurrentBans[0] != "127.0.0.3" {
				t.Fatal("currently banned address not protected")
			}
		})
	}
}

func TestIntrusionLegacyOrphanRefusesChangedOrUnknownOwnership(t *testing.T) {
	for _, kind := range []string{"nil-current", "bad-current-process", "same-lifetime", "target", "origin-unknown", "origin-save", "origin-handle", "current-handle", "table-handle", "chain-handle", "new-orphan", "changed-verdict", "extra-metadata", "bad-counter", "duplicate-handle", "duplicate-orphan", "save-extra", "save-missing", "save-foreign", "origin-unowned", "current-unowned", "directory"} {
		t.Run(kind, func(t *testing.T) {
			original, k, current := intrusionOrphanPlanFixture(t)
			target := "f2b-table"
			mutate := func(raw []byte, fn func(string, map[string]any)) []byte {
				var doc map[string][]map[string]json.RawMessage
				if json.Unmarshal(raw, &doc) != nil {
					t.Fatal("fixture")
				}
				for _, x := range doc["nftables"] {
					for kind, b := range x {
						if kind == "metainfo" {
							continue
						}
						r, e := intrusionDuplicateNftItem(b)
						if e != nil {
							t.Fatal(e)
						}
						fn(kind, r)
						x[kind], _ = json.Marshal(r)
					}
				}
				b, _ := json.Marshal(doc)
				return b
			}
			switch kind {
			case "nil-current":
				current.Timing.Bans = nil
			case "bad-current-process":
				current.Timing.ProcessStart = "01"
			case "same-lifetime":
				current.Timing.PID, current.Timing.ProcessStart = original.CurrentTiming.PID, original.CurrentTiming.ProcessStart
			case "target":
				target = "other"
			case "origin-unknown":
				original.CurrentTiming.Bans = nil
			case "origin-save":
				original.SaveIPv4 = append(original.SaveIPv4, []byte("INCOMPLETE\n")...)
			case "origin-unowned":
				original.SaveIPv4 = bytes.Replace(original.SaveIPv4, []byte(":OUTPUT ACCEPT"), []byte(":OUTPUT DROP"), 1)
			case "current-unowned":
				k.SaveIPv4 = bytes.Replace(k.SaveIPv4, []byte(":OUTPUT ACCEPT"), []byte(":OUTPUT DROP"), 1)
			case "save-extra":
				k.SaveIPv4 = bytes.Replace(k.SaveIPv4, []byte("-s 127.0.0.3/32 -j"), []byte("-s 127.0.0.3/32 -m comment --comment x -j"), 1)
			case "save-missing":
				k.SaveIPv4 = bytes.Replace(k.SaveIPv4, []byte("-A f2b-sshd -s 127.0.0.3/32 -j REJECT --reject-with icmp-port-unreachable\n"), nil, 1)
			case "save-foreign":
				k.SaveIPv4 = bytes.Replace(k.SaveIPv4, []byte("-A f2b-sshd -s 127.0.0.3/32"), []byte("-A f2b-sshd -s 127.0.0.4/32"), 1)
			case "directory":
				k.NftTables = []byte(`{"nftables":[]}`)
			default:
				fn := func(typ string, r map[string]any) {
					if r["family"] != "ip" {
						return
					}
					if kind == "table-handle" && typ == "table" && r["name"] == "filter" {
						r["handle"] = json.Number("100")
					}
					if kind == "chain-handle" && typ == "chain" && r["name"] == "f2b-sshd" {
						r["handle"] = json.Number("100")
					}
					if typ != "rule" || r["chain"] != "f2b-sshd" || r["handle"] != json.Number("6") {
						return
					}
					expr := r["expr"].([]any)
					switch kind {
					case "origin-handle", "current-handle":
						r["handle"] = json.Number("100")
					case "new-orphan":
						expr[0].(map[string]any)["match"].(map[string]any)["right"] = "127.0.0.4"
					case "changed-verdict":
						expr[2] = map[string]any{"drop": nil}
					case "extra-metadata":
						r["comment"] = "admin"
					case "bad-counter":
						expr[1] = map[string]any{"counter": map[string]any{"packets": json.Number("0")}}
					case "duplicate-handle":
						r["handle"] = json.Number("5")
					}
				}
				if kind == "origin-handle" {
					original.NftRuleset = mutate(original.NftRuleset, fn)
				} else {
					k.NftRuleset = mutate(k.NftRuleset, fn)
				}
				if kind == "duplicate-orphan" {
					var doc map[string][]map[string]json.RawMessage
					json.Unmarshal(k.NftRuleset, &doc)
					for _, x := range doc["nftables"] {
						if x["rule"] == nil {
							continue
						}
						r, _ := intrusionDuplicateNftItem(x["rule"])
						if r["family"] == "ip" && r["chain"] == "f2b-sshd" && r["handle"] == json.Number("6") {
							r["handle"] = json.Number("100")
							b, _ := json.Marshal(r)
							doc["nftables"] = append(doc["nftables"], map[string]json.RawMessage{"rule": b})
							break
						}
					}
					k.NftRuleset, _ = json.Marshal(doc)
				}
			}
			if _, _, e := planIntrusionLegacyOrphanRetirement(original, k, current.SSHPorts, current.Timing, target); e == nil {
				t.Fatal("unproved ownership or current state admitted", kind)
			}
		})
	}
}

func TestIntrusionLegacyOrphanSaveKeepsOtherTableExactLine(t *testing.T) {
	line := "-A f2b-sshd -s 127.0.0.3/32 -j REJECT --reject-with icmp-port-unreachable\n"
	raw := []byte("*nat\n" + line + "COMMIT\n*filter\n" + line + "COMMIT\n")
	next, e := intrusionLegacyOrphanSave(raw, "ip", []intrusionLegacyOrphanRule{{Family: "ip", Address: "127.0.0.3"}})
	if e != nil || string(next) != "*nat\n"+line+"COMMIT\n*filter\nCOMMIT\n" {
		t.Fatal("foreign table projection", string(next), e)
	}
	original, k, current := intrusionOrphanPlanFixture(t)
	model, p, e := planIntrusionLegacyOrphanRetirement(original, k, current.SSHPorts, current.Timing, "f2b-table")
	if e != nil {
		t.Fatal(e)
	}
	for _, r := range p.Removals {
		ip := netip.MustParseAddr(r.Address)
		if ip.Is4() != (r.Family == "ip") {
			t.Fatal("address family")
		}
	}
	if reflect.DeepEqual(model.ProjectedNft, k.NftRuleset) {
		t.Fatal("projection did not change expected rules")
	}
}
