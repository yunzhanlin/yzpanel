//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"local/panel/internal/core"
)

// Independent nft 1.0.6 JSON fixture plus the previously verified raw-rule
// contract. No kernel write or retained proof is dispatched by these tests.
func intrusionStartupShapeFixture(t *testing.T, p intrusionStartupProtectionModel) ([]byte, []byte, intrusionStartupNativeRulesProof) {
	t.Helper()
	meta := map[string]any{"metainfo": map[string]any{"version": "1.0.6", "release_name": "Lester Gooch #5", "json_schema_version": 1}}
	table := map[string]any{"table": map[string]any{"family": "inet", "name": p.Table, "handle": 1}}
	objects := []any{meta, table,
		map[string]any{"set": map[string]any{"family": "inet", "table": p.Table, "name": "ports", "handle": 2, "type": "inet_service", "flags": []string{"constant"}, "elem": p.Ports}},
		map[string]any{"chain": map[string]any{"family": "inet", "table": p.Table, "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": -1, "policy": "accept"}},
	}
	proof := intrusionStartupNativeRulesProof{Format: 1, Scope: "exact-rule-expressions-only", Table: p.Table, NetNS: p.Spec.NetNS, Generation: 7, RawSHA256: core.Hash("raw-fixture-not-native-evidence"), Rows: []intrusionStartupNativeRule{}}
	var previous uint64
	for i, row := range p.Rows {
		family := "ip"
		if netip.MustParseAddr(row.IP).Is6() {
			family = "ip6"
		}
		expressions := []any{
			map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": family, "field": "saddr"}}, "right": row.IP}},
			map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "tcp", "field": "dport"}}, "right": "@ports"}},
		}
		if !row.Permanent {
			expressions = append(expressions, map[string]any{"match": map[string]any{"op": "<", "left": map[string]any{"meta": map[string]any{"key": "time"}}, "right": "2023-11-15 06:23:20"}})
		}
		expressions = append(expressions, map[string]any{"counter": map[string]any{"packets": 9, "bytes": 400}}, map[string]any{"reject": map[string]any{"type": "icmpx", "expr": "port-unreachable"}})
		handle := uint64(i + 3)
		objects = append(objects, map[string]any{"rule": map[string]any{"family": "inet", "table": p.Table, "chain": "input", "handle": handle, "expr": expressions}})
		proof.Rows = append(proof.Rows, intrusionStartupNativeRule{IP: row.IP, Handle: handle, Previous: previous, EndNS: row.EndNS, Permanent: row.Permanent})
		previous = handle
	}
	model, _ := json.Marshal(p)
	proof.ModelSHA256 = core.Hash(string(model))
	shape, _ := json.Marshal(proof.Rows)
	proof.ShapeSHA256 = core.Hash(string(shape))
	full, _ := json.Marshal(map[string]any{"nftables": objects})
	dir, _ := json.Marshal(map[string]any{"nftables": []any{meta, table}})
	return full, dir, proof
}

func TestIntrusionStartupShapeCompleteScope(t *testing.T) {
	for _, rows := range [][]intrusionCurrentTicket{intrusionStartupProtectionFixtureRows(), {}} {
		p := intrusionStartupProtectionFixture(t, rows)
		full, dir, rules := intrusionStartupShapeFixture(t, p)
		original := bytes.Clone(full)
		proof, rest, tables, e := inspectIntrusionStartupProtectionShape(p, full, dir, rules)
		if e != nil || !proof.CurrentShapeVerified || proof.OriginVerified || proof.FullKernelVerified || proof.MutationAuthorized || proof.TableHandle != 1 || proof.ChainHandle != 1 || proof.PortSetHandle != 2 || proof.Generation != 7 || len(proof.Rules.Rows) != len(rows) {
			t.Fatal(proof, e)
		}
		if !bytes.Equal(full, original) || bytes.Contains(rest, []byte(p.Table)) || bytes.Contains(tables, []byte(p.Table)) {
			t.Fatal("caller input changed or target not removed from remainder")
		}
		if _, e = intrusionStartupShapeDocument(rest); e != nil {
			t.Fatal(e)
		}
	}
}

func TestIntrusionStartupShapeRefusesIncompleteOrChangedObjects(t *testing.T) {
	p := intrusionStartupProtectionFixture(t, intrusionStartupProtectionFixtureRows())
	full, dir, rules := intrusionStartupShapeFixture(t, p)
	if _, _, _, e := inspectIntrusionStartupProtectionShape(p, full, dir, rules); e != nil {
		t.Fatal("valid baseline must pass before refusal cases", e)
	}
	for _, kind := range []string{"table-extra", "table-case", "table-handle", "chain-priority", "chain-hook", "chain-policy", "chain-extra", "empty-extra-chain", "extra-set", "extra-map", "set-type", "set-flags", "set-ports", "set-duplicate-port", "set-range", "set-float", "set-extra", "missing-set", "missing-chain", "missing-rule", "rule-accept", "rule-jump", "rule-source", "rule-date", "rule-handle", "rule-extra", "counter-negative", "counter-overflow", "counter-extra", "unknown-kind", "unknown-family", "duplicate-table", "duplicate-rule", "missing-meta", "duplicate-meta"} {
		t.Run(kind, func(t *testing.T) {
			objects, e := intrusionStartupShapeDocument(full)
			if e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "table-extra":
				objects[1]["table"]["flags"] = []any{"dormant"}
			case "table-case":
				objects[1]["table"]["Name"] = p.Table
			case "table-handle":
				objects[1]["table"]["handle"] = json.Number("9007199254740992")
			case "chain-priority":
				objects[3]["chain"]["prio"] = json.Number("0")
			case "chain-hook":
				objects[3]["chain"]["hook"] = "output"
			case "chain-policy":
				objects[3]["chain"]["policy"] = "drop"
			case "chain-extra":
				objects[3]["chain"]["comment"] = "administrator"
			case "empty-extra-chain":
				objects = append(objects, map[string]map[string]any{"chain": {"family": "inet", "table": p.Table, "name": "empty", "handle": json.Number("90")}})
			case "extra-set", "extra-map", "unknown-kind":
				k := strings.TrimPrefix(kind, "extra-")
				if kind == "unknown-kind" {
					k = "future"
				}
				objects = append(objects, map[string]map[string]any{k: {"family": "inet", "table": p.Table, "name": "extra", "handle": json.Number("90")}})
			case "set-type":
				objects[2]["set"]["type"] = "ipv4_addr"
			case "set-flags":
				objects[2]["set"]["flags"] = []any{"constant", "timeout"}
			case "set-ports":
				objects[2]["set"]["elem"] = []any{json.Number("22")}
			case "set-duplicate-port":
				objects[2]["set"]["elem"] = []any{json.Number("2882"), json.Number("2882")}
			case "set-range":
				objects[2]["set"]["elem"] = []any{map[string]any{"range": []any{json.Number("22"), json.Number("2882")}}}
			case "set-float":
				objects[2]["set"]["elem"] = []any{json.Number("2882.0")}
			case "set-extra":
				objects[2]["set"]["timeout"] = json.Number("600")
			case "missing-set":
				objects = append(objects[:2], objects[3:]...)
			case "missing-chain":
				objects = append(objects[:3], objects[4:]...)
			case "missing-rule":
				objects = objects[:len(objects)-1]
			case "rule-accept", "rule-jump", "rule-source", "rule-date", "counter-negative", "counter-overflow", "counter-extra":
				ex := objects[4]["rule"]["expr"].([]any)
				switch kind {
				case "rule-accept":
					ex[len(ex)-1] = map[string]any{"accept": nil}
				case "rule-jump":
					ex[len(ex)-1] = map[string]any{"jump": map[string]any{"target": "elsewhere"}}
				case "rule-source":
					ex[0].(map[string]any)["match"].(map[string]any)["right"] = "127.0.0.93"
				case "rule-date":
					ex[2].(map[string]any)["match"].(map[string]any)["right"] = "2023-02-30 00:00:00"
				case "counter-negative":
					ex[3].(map[string]any)["counter"].(map[string]any)["bytes"] = json.Number("-1")
				case "counter-overflow":
					ex[3].(map[string]any)["counter"].(map[string]any)["bytes"] = json.Number("18446744073709551616")
				case "counter-extra":
					ex[3].(map[string]any)["counter"].(map[string]any)["reset"] = true
				}
			case "rule-handle":
				objects[4]["rule"]["handle"] = json.Number("99")
			case "rule-extra":
				objects[4]["rule"]["comment"] = "administrator"
			case "unknown-family":
				objects[1]["table"]["family"] = "future"
			case "duplicate-table":
				objects = append(objects, objects[1])
			case "duplicate-rule":
				objects = append(objects, objects[4])
			case "missing-meta":
				objects = objects[1:]
			case "duplicate-meta":
				objects = append(objects, objects[0])
			}
			b, _ := json.Marshal(map[string]any{"nftables": objects})
			if _, _, _, e = inspectIntrusionStartupProtectionShape(p, b, dir, rules); e == nil {
				t.Fatal("changed/incomplete object accepted")
			}
		})
	}
}

func TestIntrusionStartupShapeOriginalProofAndDirectory(t *testing.T) {
	p := intrusionStartupProtectionFixture(t, intrusionStartupProtectionFixtureRows())
	full, dir, proof := intrusionStartupShapeFixture(t, p)
	if _, _, _, e := inspectIntrusionStartupProtectionShape(p, full, dir, proof); e != nil {
		t.Fatal("valid original proof must pass before refusal cases", e)
	}
	proofBytes, _ := json.Marshal(proof)
	for _, kind := range []string{"scope", "model", "namespace", "generation", "raw", "row-deadline", "row-order", "shape", "whole", "authorized", "directory-missing", "directory-handle", "directory-extra", "duplicate-field", "case-alias", "trailing", "null-root"} {
		t.Run(kind, func(t *testing.T) {
			var r intrusionStartupNativeRulesProof
			json.Unmarshal(proofBytes, &r)
			b, d := bytes.Clone(full), bytes.Clone(dir)
			switch kind {
			case "scope":
				r.Scope = "all-kernel"
			case "model":
				r.ModelSHA256 = core.Hash("other")
			case "namespace":
				r.NetNS++
			case "generation":
				r.Generation = 0
			case "raw":
				r.RawSHA256 = ""
			case "row-deadline":
				r.Rows[0].EndNS++
			case "row-order":
				r.Rows[1].Previous = 0
			case "shape":
				r.ShapeSHA256 = core.Hash("other")
			case "whole":
				r.WholeProtectionVerified = true
			case "authorized":
				r.MutationAuthorized = true
			case "directory-missing":
				d = []byte(`{"nftables":[]}`)
			case "directory-handle":
				d = bytes.Replace(d, []byte(`"handle":1`), []byte(`"handle":99`), 1)
			case "directory-extra":
				o, _ := intrusionStartupShapeDocument(d)
				o = append(o, map[string]map[string]any{"table": {"family": "inet", "name": "other", "handle": json.Number("99")}})
				d, _ = json.Marshal(map[string]any{"nftables": o})
			case "duplicate-field":
				b = bytes.Replace(b, []byte(`"handle":1`), []byte(`"handle":1,"handle":1`), 1)
			case "case-alias":
				b = bytes.Replace(b, []byte(`"handle":1`), []byte(`"handle":1,"Handle":1`), 1)
			case "trailing":
				b = append(b, []byte(`{}`)...)
			case "null-root":
				b = []byte(`{"nftables":null}`)
			}
			if _, _, _, e := inspectIntrusionStartupProtectionShape(p, b, d, r); e == nil {
				t.Fatal("changed original proof/directory accepted")
			}
		})
	}
}

func TestIntrusionStartupShapeRemainderAndCapacity(t *testing.T) {
	p := intrusionStartupProtectionFixture(t, intrusionStartupProtectionFixtureRows())
	full, dir, rules := intrusionStartupShapeFixture(t, p)
	o, _ := intrusionStartupShapeDocument(full)
	d, _ := intrusionStartupShapeDocument(dir)
	other := map[string]map[string]any{"table": {"family": "inet", "name": "administrator", "handle": json.Number("9"), "comment": "do not delete"}}
	o = append(o, other, map[string]map[string]any{"chain": {"family": "inet", "table": "administrator", "name": "empty", "handle": json.Number("1")}})
	d = append(d, other)
	b, _ := json.Marshal(map[string]any{"nftables": o})
	directory, _ := json.Marshal(map[string]any{"nftables": d})
	first, rest, remainingDir, e := inspectIntrusionStartupProtectionShape(p, b, directory, rules)
	if e != nil || !bytes.Contains(rest, []byte("do not delete")) || !bytes.Contains(remainingDir, []byte("administrator")) {
		t.Fatal(e)
	}
	changed := bytes.Replace(b, []byte(`"packets":9`), []byte(`"packets":18446744073709551615`), -1)
	second, _, _, e := inspectIntrusionStartupProtectionShape(p, changed, directory, rules)
	if e != nil || first.TargetShapeSHA256 != second.TargetShapeSHA256 || first.RemainingDocumentSHA256 != second.RemainingDocumentSHA256 {
		t.Fatal("typed counters changed comparison", e)
	}
	changed = bytes.Replace(b, []byte(`"empty"`), []byte(`"empty_changed"`), 1)
	third, _, _, e := inspectIntrusionStartupProtectionShape(p, changed, directory, rules)
	if e != nil || third.RemainingDocumentSHA256 == first.RemainingDocumentSHA256 || third.FullKernelVerified {
		t.Fatal("other metadata discarded or scope escalated", e)
	}
	o[len(o)-1]["chain"]["comment"] = strings.Repeat("x", intrusionLegacySaveBytes)
	oversize, _ := json.Marshal(map[string]any{"nftables": o})
	if _, _, _, e = inspectIntrusionStartupProtectionShape(p, oversize, directory, rules); e == nil {
		t.Fatal("old remainder bound widened")
	}
	if _, e = intrusionStartupShapeDocument(append(b, bytes.Repeat([]byte(" "), intrusionStartupShapeBytes)...)); e == nil {
		t.Fatal("full bound widened")
	}
	many := make([]intrusionCurrentTicket, 512)
	for i := range many {
		many[i] = intrusionCurrentTicket{IP: fmt.Sprintf("192.0.%d.%d", i/256, i%256), Object: uint64(i + 1), Start: 1700000000.5, Duration: 600, End: 1700000600.5, Banned: true, BanCount: 1}
	}
	p = intrusionStartupProtectionFixture(t, many)
	b, directory, rules = intrusionStartupShapeFixture(t, p)
	var spaced bytes.Buffer
	if e = json.Indent(&spaced, b, "", " "); e != nil {
		t.Fatal(e)
	}
	b = spaced.Bytes()
	got, _, _, e := inspectIntrusionStartupProtectionShape(p, b, directory, rules)
	if e != nil || len(got.Rules.Rows) != 512 || len(b) < 256<<10 {
		t.Fatal("complete512 scope/bound", len(b), e)
	}
	if !reflect.DeepEqual(p.Ports, []int{2882}) {
		t.Fatal("fixture original ports changed")
	}
}
