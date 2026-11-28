//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

const intrusionStartupShapeBytes = 2 << 20

type intrusionStartupProtectionShapeProof struct {
	Format                  int                              `json:"format"`
	Scope                   string                           `json:"scope"`
	Table                   string                           `json:"table"`
	TableHandle             uint64                           `json:"table_handle"`
	ChainHandle             uint64                           `json:"chain_handle"`
	PortSetHandle           uint64                           `json:"port_set_handle"`
	NetNS                   uint64                           `json:"netns"`
	Generation              uint32                           `json:"generation"`
	ModelSHA256             string                           `json:"model_sha256"`
	TargetShapeSHA256       string                           `json:"target_shape_sha256"`
	DirectorySHA256         string                           `json:"directory_sha256"`
	RemainingDocumentSHA256 string                           `json:"remaining_document_sha256"`
	Rules                   intrusionStartupNativeRulesProof `json:"rules"`
	CurrentShapeVerified    bool                             `json:"current_shape_verified"`
	OriginVerified          bool                             `json:"origin_verified"`
	FullKernelVerified      bool                             `json:"full_kernel_verified"`
	MutationAuthorized      bool                             `json:"mutation_authorized"`
}

func intrusionStartupJSONUint(v any, zero bool) (uint64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("内核整数类型未知")
	}
	u, e := strconv.ParseUint(string(n), 10, 64)
	if e != nil || strconv.FormatUint(u, 10) != string(n) || !zero && u == 0 {
		return 0, errors.New("内核整数不是完整规范值")
	}
	return u, nil
}
func intrusionStartupJSONHandle(v any) (uint64, error) {
	u, e := intrusionStartupJSONUint(v, false)
	if e != nil || u > 1<<53-1 {
		return 0, errors.New("内核句柄无效")
	}
	return u, nil
}
func intrusionStartupShapeDocument(raw []byte) ([]map[string]map[string]any, error) {
	var doc map[string][]map[string]map[string]any
	var checked json.RawMessage
	if len(raw) == 0 || len(raw) > intrusionStartupShapeBytes || decodeIntrusionNativeJSON(raw, &checked, map[string]bool{"nftables": true}, 262144) != nil {
		return nil, errors.New("临时保护完整JSON缺失、重复或超限")
	}
	// The common validator closes duplicates/depth, but its final typed decode
	// intentionally uses ordinary numbers. Preserve raw bytes there and use
	// exact json.Number only for this complete-shape reader.
	d := json.NewDecoder(bytes.NewReader(checked))
	d.UseNumber()
	if d.Decode(&doc) != nil || len(doc) != 1 || doc["nftables"] == nil || len(doc["nftables"]) > 4612 {
		return nil, errors.New("临时保护完整JSON缺失、重复或超限")
	}
	return doc["nftables"], nil
}
func intrusionStartupShapeMeta(m map[string]any) error {
	if !intrusionNftObjectKeys(m, []string{"version", "release_name", "json_schema_version"}) || m["json_schema_version"] != json.Number("1") {
		return errors.New("临时保护传输元数据未知")
	}
	for _, k := range []string{"version", "release_name"} {
		s, ok := m[k].(string)
		if !ok || len(s) < 1 || len(s) > 128 || strings.ContainsAny(s, "\r\n\x00") {
			return errors.New("临时保护传输版本未知")
		}
	}
	return nil
}
func intrusionStartupShapeCounter(value any) error {
	m, ok := value.(map[string]any)
	if !ok || !intrusionNftObjectKeys(m, []string{"packets", "bytes"}) {
		return errors.New("临时保护计数器结构未知")
	}
	for _, k := range []string{"packets", "bytes"} {
		if _, e := intrusionStartupJSONUint(m[k], true); e != nil {
			return e
		}
		m[k] = json.Number("0")
	}
	return nil
}

func intrusionStartupShapeRule(item map[string]any, row intrusionStartupProtectionRow, proof intrusionStartupNativeRule) error {
	if !intrusionNftObjectKeys(item, []string{"family", "table", "chain", "handle", "expr"}) || item["chain"] != "input" {
		return errors.New("临时保护JSON规则含未知字段或链")
	}
	h, e := intrusionStartupJSONHandle(item["handle"])
	if e != nil || h != proof.Handle {
		return errors.New("临时保护JSON与原生规则句柄不同")
	}
	expressions, ok := item["expr"].([]any)
	count := 5
	if row.Permanent {
		count = 4
	}
	if !ok || len(expressions) != count {
		return errors.New("临时保护JSON规则表达式不完整")
	}
	family := "ip"
	if netip.MustParseAddr(row.IP).Is6() {
		family = "ip6"
	}
	expected := []any{
		map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": family, "field": "saddr"}}, "right": row.IP}},
		map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "tcp", "field": "dport"}}, "right": "@ports"}},
	}
	if !row.Permanent {
		outer, ok := expressions[2].(map[string]any)
		if !ok || len(outer) != 1 {
			return errors.New("临时保护日期表达式未知")
		}
		match, ok := outer["match"].(map[string]any)
		if !ok {
			return errors.New("临时保护日期匹配未知")
		}
		label, ok := match["right"].(string)
		date, e := time.Parse("2006-01-02 15:04:05", label)
		if !ok || e != nil || date.Format("2006-01-02 15:04:05") != label {
			return errors.New("临时保护日期显示不是已知完整格式")
		}
		expected = append(expected, map[string]any{"match": map[string]any{"op": "<", "left": map[string]any{"meta": map[string]any{"key": "time"}}, "right": label}})
	}
	counterIndex := len(expected)
	counter, ok := expressions[counterIndex].(map[string]any)
	if !ok || len(counter) != 1 {
		return errors.New("临时保护计数语句未知")
	}
	if e = intrusionStartupShapeCounter(counter["counter"]); e != nil {
		return e
	}
	expected = append(expected, map[string]any{"counter": map[string]any{"packets": json.Number("0"), "bytes": json.Number("0")}}, map[string]any{"reject": map[string]any{"type": "icmpx", "expr": "port-unreachable"}})
	if !reflect.DeepEqual(expressions, expected) {
		return errors.New("临时保护JSON规则语义与精确原规则不同")
	}
	// Explicit COMPARISON projection only: the date label is lossy display;
	// exact native proof above supplies this value. Never render it for replay.
	if !row.Permanent {
		expressions[2].(map[string]any)["match"].(map[string]any)["right"] = json.Number(strconv.FormatUint(row.EndNS, 10))
	}
	return nil
}

// Only normalize explicit transport metadata and positively typed counters.
// Keep EVERY other JSON attribute, even one unknown to policy semantics.
// This fingerprint is NOT exact raw validation of the remaining policy:
// nft's formatting can be lossy there too. FullKernelVerified stays false.
func intrusionStartupRemainingDocumentIdentity(objects []map[string]map[string]any) (string, error) {
	out := []map[string]map[string]any{}
	for _, o := range objects {
		for kind, item := range o {
			if kind == "metainfo" {
				continue
			}
			if kind == "rule" {
				if expressions, ok := item["expr"].([]any); ok {
					for _, x := range expressions {
						part, ok := x.(map[string]any)
						if !ok {
							continue
						}
						if counter, ok := part["counter"].(map[string]any); ok && len(part) == 1 && len(counter) == 2 {
							if intrusionStartupShapeCounter(counter) != nil {
								return "", errors.New("其余规则计数器未知")
							}
						}
					}
				}
			}
			if kind == "counter" && intrusionNftObjectKeys(item, []string{"family", "table", "name", "handle", "packets", "bytes"}, "comment") {
				for _, k := range []string{"packets", "bytes"} {
					if _, e := intrusionStartupJSONUint(item[k], true); e != nil {
						return "", e
					}
					item[k] = json.Number("0")
				}
			}
			out = append(out, o)
		}
	}
	b, e := json.Marshal(out)
	return core.Hash(string(b)), e
}

func inspectIntrusionStartupProtectionShape(p intrusionStartupProtectionModel, full, directory []byte, rules intrusionStartupNativeRulesProof) (out intrusionStartupProtectionShapeProof, otherRuleset, otherDirectory []byte, err error) {
	if e := validateIntrusionStartupProtectionModel(p); e != nil {
		return out, nil, nil, e
	}
	model, _ := json.Marshal(p)
	if rules.Format != 1 || rules.Scope != "exact-rule-expressions-only" || rules.Table != p.Table || rules.NetNS != p.Spec.NetNS || rules.Generation == 0 || rules.Generation == ^uint32(0) || rules.ModelSHA256 != core.Hash(string(model)) || !intrusionBackendDigestValid(rules.RawSHA256) || rules.WholeProtectionVerified || rules.MutationAuthorized || len(rules.Rows) != len(p.Rows) {
		return out, nil, nil, errors.New("缺同完整模型的精确原生规则回执")
	}
	normalized := append([]intrusionStartupNativeRule{}, rules.Rows...)
	seenHandles := map[uint64]bool{}
	var previous uint64
	for i, r := range rules.Rows {
		expected := p.Rows[i]
		if r.IP != expected.IP || r.EndNS != expected.EndNS || r.Permanent != expected.Permanent || r.Handle == 0 || r.Handle > 1<<53-1 || r.Previous != previous || seenHandles[r.Handle] {
			return out, nil, nil, errors.New("原生规则回执内容或句柄顺序不同")
		}
		previous = r.Handle
		seenHandles[r.Handle] = true
		normalized[i].Packets = 0
		normalized[i].Bytes = 0
	}
	shape, _ := json.Marshal(normalized)
	if core.Hash(string(shape)) != rules.ShapeSHA256 {
		return out, nil, nil, errors.New("原生规则回执规范摘要不同")
	}
	objects, e := intrusionStartupShapeDocument(full)
	if e != nil {
		return out, nil, nil, e
	}
	tables, e := intrusionStartupShapeDocument(directory)
	if e != nil {
		return out, nil, nil, e
	}
	own := []map[string]map[string]any{}
	other := []map[string]map[string]any{}
	allTables := map[string]map[string]any{}
	meta := false
	ownCount := map[string]int{}
	ruleIndex := 0
	identities := map[string]bool{}
	for _, o := range objects {
		if len(o) != 1 {
			return out, nil, nil, errors.New("完整内核对象不唯一")
		}
		for kind, item := range o {
			if kind == "metainfo" {
				if meta || intrusionStartupShapeMeta(item) != nil {
					return out, nil, nil, errors.New("完整内核元数据重复或未知")
				}
				meta = true
				other = append(other, o)
				continue
			}
			if !slices.Contains([]string{"table", "chain", "rule", "set", "map", "flowtable", "counter", "quota", "ct helper", "ct timeout", "ct expectation", "limit", "synproxy", "secmark"}, kind) {
				return out, nil, nil, errors.New("完整内核含未知对象类型")
			}
			family, ok := item["family"].(string)
			if !ok || !slices.Contains([]string{"ip", "ip6", "inet", "arp", "bridge", "netdev"}, family) {
				return out, nil, nil, errors.New("完整内核对象地址族未知")
			}
			table, ok := item["table"].(string)
			if kind == "table" {
				table, ok = item["name"].(string)
			}
			if !ok || !intrusionNftName(table) {
				return out, nil, nil, errors.New("完整内核对象表身份未知")
			}
			handle, e := intrusionStartupJSONHandle(item["handle"])
			if e != nil {
				return out, nil, nil, e
			}
			identity := fmt.Sprint(kind, ":", family, ":", table, ":", handle)
			if identities[identity] {
				return out, nil, nil, errors.New("完整内核对象句柄重复")
			}
			identities[identity] = true
			key := family + ":" + table
			if kind == "table" {
				if allTables[key] != nil {
					return out, nil, nil, errors.New("完整表声明重复")
				}
				allTables[key] = item
			} else if allTables[key] == nil {
				return out, nil, nil, errors.New("完整内核对象缺表声明")
			}
			if family != "inet" || table != p.Table {
				other = append(other, o)
				continue
			}
			ownCount[kind]++
			if kind != "rule" && ownCount[kind] > 1 {
				return out, nil, nil, errors.New("目标内核范围含额外对象")
			}
			switch kind {
			case "table":
				if !intrusionNftObjectKeys(item, []string{"family", "name", "handle"}) {
					return out, nil, nil, errors.New("目标表标志或属性不同")
				}
				out.TableHandle = handle
			case "chain":
				if !intrusionNftObjectKeys(item, []string{"family", "table", "name", "handle", "type", "hook", "prio", "policy"}) || item["name"] != "input" || item["type"] != "filter" || item["hook"] != "input" || item["prio"] != json.Number("-1") || item["policy"] != "accept" {
					return out, nil, nil, errors.New("目标基链钩子/优先级/策略不同")
				}
				out.ChainHandle = handle
			case "set":
				if !intrusionNftObjectKeys(item, []string{"family", "table", "name", "type", "handle", "flags", "elem"}) || item["name"] != "ports" || item["type"] != "inet_service" || !reflect.DeepEqual(item["flags"], []any{"constant"}) {
					return out, nil, nil, errors.New("目标原端口集合类型/标志不同")
				}
				elems, ok := item["elem"].([]any)
				if !ok || len(elems) != len(p.Ports) {
					return out, nil, nil, errors.New("目标原端口集合不完整")
				}
				ports := make([]int, 0, len(elems))
				for _, x := range elems {
					n, e := intrusionStartupJSONUint(x, false)
					if e != nil || n > 65535 {
						return out, nil, nil, errors.New("目标端口集合含未知元素")
					}
					ports = append(ports, int(n))
				}
				slices.Sort(ports)
				if !slices.Equal(ports, p.Ports) {
					return out, nil, nil, errors.New("目标端口集合与完整原端口不同")
				}
				out.PortSetHandle = handle
			case "rule":
				if ruleIndex >= len(p.Rows) {
					return out, nil, nil, errors.New("目标表含额外规则")
				}
				if e = intrusionStartupShapeRule(item, p.Rows[ruleIndex], rules.Rows[ruleIndex]); e != nil {
					return out, nil, nil, e
				}
				ruleIndex++
			default:
				return out, nil, nil, errors.New("目标表含未知对象，未忽略")
			}
			own = append(own, o)
		}
	}
	if !meta || ownCount["table"] != 1 || ownCount["chain"] != 1 || ownCount["set"] != 1 || ruleIndex != len(p.Rows) {
		return out, nil, nil, errors.New("目标完整表/链/set/规则范围缺失")
	}
	directoryMeta := false
	directoryTables := map[string]map[string]any{}
	otherTables := []map[string]map[string]any{}
	for _, o := range tables {
		if len(o) != 1 {
			return out, nil, nil, errors.New("表目录对象不唯一")
		}
		for kind, item := range o {
			if kind == "metainfo" {
				if directoryMeta || intrusionStartupShapeMeta(item) != nil {
					return out, nil, nil, errors.New("表目录元数据未知")
				}
				directoryMeta = true
				otherTables = append(otherTables, o)
				continue
			}
			if kind != "table" {
				return out, nil, nil, errors.New("表目录含非表对象")
			}
			family, fok := item["family"].(string)
			name, nok := item["name"].(string)
			key := family + ":" + name
			if !fok || !nok || directoryTables[key] != nil || !reflect.DeepEqual(item, allTables[key]) {
				return out, nil, nil, errors.New("完整规则集和表目录不一致")
			}
			directoryTables[key] = item
			if key != "inet:"+p.Table {
				otherTables = append(otherTables, o)
			}
		}
	}
	if !directoryMeta || len(directoryTables) != len(allTables) {
		return out, nil, nil, errors.New("完整表目录有遗漏")
	}
	otherRuleset, e = json.Marshal(map[string]any{"nftables": other})
	if e != nil {
		return out, nil, nil, e
	}
	if len(otherRuleset) > intrusionLegacySaveBytes {
		return out, nil, nil, errors.New("其余原完整内核超过原观察容量")
	}
	otherDirectory, e = json.Marshal(map[string]any{"nftables": otherTables})
	if e != nil {
		return out, nil, nil, e
	}
	remaining, e := intrusionStartupRemainingDocumentIdentity(other)
	if e != nil {
		return out, nil, nil, e
	}
	ownRaw, _ := json.Marshal(own)
	dirRaw, _ := json.Marshal(tables)
	out.Format = 1
	out.Scope = "complete-derived-target-shape"
	out.Table = p.Table
	out.NetNS = p.Spec.NetNS
	out.Generation = rules.Generation
	out.ModelSHA256 = rules.ModelSHA256
	out.TargetShapeSHA256 = core.Hash(string(ownRaw))
	out.DirectorySHA256 = core.Hash(string(dirRaw))
	out.RemainingDocumentSHA256 = remaining
	out.Rules = rules
	out.CurrentShapeVerified = true
	return out, otherRuleset, otherDirectory, nil
}
