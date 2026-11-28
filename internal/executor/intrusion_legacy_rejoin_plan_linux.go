//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

const intrusionLegacyDuplicateLimit = 1024

// A fixed legacy rule identity, NEVER a caller-provided table, chain or script.
// Retain must remain present in the same complete current snapshot.
type intrusionLegacyRuleRemoval struct {
	Family  string `json:"family"`
	Address string `json:"address"`
	Handle  uint64 `json:"handle"`
	Retain  uint64 `json:"retain"`
}

// Pure repair MODEL, not runtime admission or dispatch authority. The ordinary
// validator still rejects duplicates. A production caller must first bind a
// durable original-job recovery checkpoint and the actual new service lifetime.
// Projected bytes are comparison data only and must never be replayed.
type intrusionLegacyDuplicatePlan struct {
	Removals        []intrusionLegacyRuleRemoval `json:"removals"`
	ProjectedIPv4   []byte                       `json:"projected_ipv4"`
	ProjectedIPv6   []byte                       `json:"projected_ipv6"`
	ProjectedNft    []byte                       `json:"projected_nft"`
	IPv4            intrusionLegacyKernelScope   `json:"ipv4"`
	IPv6            intrusionLegacyKernelScope   `json:"ipv6"`
	RulesetSHA256   string                       `json:"ruleset_sha256"`
	DirectorySHA256 string                       `json:"directory_sha256"`
}

func intrusionLegacyDuplicateSave(raw []byte, family string, bans []netip.Addr) ([]byte, map[string]int, error) {
	if len(raw) > intrusionLegacySaveBytes {
		return nil, nil, errors.New("原重复规则SAVE超过固定容量")
	}
	known := map[string]string{}
	bits, reject := "32", "icmp-port-unreachable"
	if family == "ip6" {
		bits, reject = "128", "icmp6-port-unreachable"
	}
	for _, ip := range bans {
		if ip.Is4() == (family == "ip") {
			line := "-A f2b-sshd -s " + ip.String() + "/" + bits + " -j REJECT --reject-with " + reject
			known[line] = family + ":" + ip.String()
		}
	}
	lines := strings.Split(string(raw), "\n")
	counts, drop := map[string]int{}, map[int]bool{}
	filterLine := map[int]bool{}
	table := ""
	for i, line := range lines {
		if strings.HasPrefix(line, "*") {
			table = strings.TrimPrefix(line, "*")
		} else if line == "COMMIT" {
			table = ""
		} else if table == "filter" {
			filterLine[i] = true
		}
	}
	rules := 0
	// Retain the LAST identical protective rule, including its original counter
	// and handle in nft. No return/jump/unknown rule is dropped by this model.
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.HasPrefix(lines[i], "-A ") {
			rules++
		}
		if key, ok := known[lines[i]]; ok && filterLine[i] {
			counts[key]++
			if counts[key] > 1 {
				drop[i] = true
			}
		}
	}
	if rules > 2048 {
		return nil, nil, errors.New("原重复规则库存超过完整SAVE容量")
	}
	next := make([]string, 0, len(lines))
	for i, line := range lines {
		if !drop[i] {
			next = append(next, line)
		}
	}
	return []byte(strings.Join(next, "\n")), counts, nil
}

func intrusionDuplicateRuleIdentity(item map[string]any) ([]byte, error) {
	// Only positive, typed packet/byte counters are normalized for equality.
	// Every other field, including unknown metadata, remains and is subsequently
	// checked by the unmodified full strict validator on the retained object.
	copyRaw, err := json.Marshal(item)
	if err != nil {
		return nil, err
	}
	var copyItem map[string]any
	d := json.NewDecoder(bytes.NewReader(copyRaw))
	d.UseNumber()
	if d.Decode(&copyItem) != nil {
		return nil, errors.New("重复规则图像无法完整复制")
	}
	delete(copyItem, "handle")
	expr, ok := copyItem["expr"].([]any)
	if !ok || len(expr) != 3 {
		return nil, errors.New("重复候选不是完整地址拒绝规则")
	}
	middle, ok := expr[1].(map[string]any)
	if !ok || len(middle) != 1 {
		return nil, errors.New("重复候选计数器结构未知")
	}
	values, ok := middle["counter"].(map[string]any)
	if !ok || len(values) != 2 || !intrusionNftCounterNumber(values["packets"]) || !intrusionNftCounterNumber(values["bytes"]) {
		return nil, errors.New("重复候选计数器不是完整计数")
	}
	middle["counter"] = map[string]any{}
	return json.Marshal(copyItem)
}

// The complete source document has already passed duplicate-key/size/depth
// validation. Preserve exact integer tokens here; the generic typed-record
// decoder intentionally uses float64 for map values and is not suitable for
// opaque nft handles/counters.
func intrusionDuplicateNftItem(raw []byte) (map[string]any, error) {
	var item map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if e := d.Decode(&item); e != nil {
		return nil, e
	}
	if item == nil {
		return nil, errors.New("原nft对象不是完整映射")
	}
	if _, e := d.Token(); e != io.EOF {
		return nil, errors.New("原nft对象有尾随内容")
	}
	return item, nil
}

func planIntrusionLegacyDuplicateRepair(k intrusionBackendKernelObservation, ports []int, wire intrusionLiveBanWire, target string) (out intrusionLegacyDuplicatePlan, err error) {
	encoded, e := json.Marshal(wire)
	if e != nil {
		return out, e
	}
	rows, e := intrusionLiveBansDecode(encoded, wire.PID, wire.ProcessStart)
	if e != nil || len(rows) == 0 || intrusionJournalPorts(ports) != nil || target != "f2b-table" {
		return out, errors.New("重复修复模型缺完整当前票据/端口或固定目标")
	}
	bans := make([]netip.Addr, 0, len(rows))
	wanted := map[string]bool{}
	for _, row := range rows {
		bans = append(bans, row.Address)
		family := "ip6"
		if row.Address.Is4() {
			family = "ip"
		}
		wanted[family+":"+row.Address.String()] = true
	}
	var v4Counts, v6Counts map[string]int
	if out.ProjectedIPv4, v4Counts, err = intrusionLegacyDuplicateSave(k.SaveIPv4, "ip", bans); err != nil {
		return out, err
	}
	if out.ProjectedIPv6, v6Counts, err = intrusionLegacyDuplicateSave(k.SaveIPv6, "ip6", bans); err != nil {
		return out, err
	}
	// This validates ALL original SAVE syntax and policy after removing only
	// exact repeated stock lines; malformed or foreign addresses remain refused.
	if out.IPv4, err = inspectIntrusionLegacySave(out.ProjectedIPv4, "ip", ports, bans, "active"); err != nil {
		return out, err
	}
	if out.IPv6, err = inspectIntrusionLegacySave(out.ProjectedIPv6, "ip6", ports, bans, "active"); err != nil {
		return out, err
	}
	var doc map[string][]map[string]json.RawMessage
	if len(k.NftRuleset) == 0 || len(k.NftRuleset) > intrusionLegacySaveBytes || decodeIntrusionNativeJSON(k.NftRuleset, &doc, map[string]bool{"nftables": true}, 30000) != nil || doc["nftables"] == nil || len(doc["nftables"]) > 4096 {
		return out, errors.New("重复修复模型缺完整有界nft图像")
	}
	identities, counts := map[string]bool{}, map[string]int{}
	kept := map[string][]byte{}
	keptHandle := map[string]uint64{}
	drop := map[int]bool{}
	// Inspect original handles BEFORE projecting any rule out, so duplicate
	// handles or malformed removed objects cannot disappear from validation.
	for _, object := range doc["nftables"] {
		if len(object) != 1 {
			return out, errors.New("原nft对象不唯一")
		}
		for kind, raw := range object {
			if kind == "metainfo" {
				continue
			}
			item, e := intrusionDuplicateNftItem(raw)
			if e != nil {
				return out, errors.New("原nft句柄对象未知")
			}
			h, ok := item["handle"].(json.Number)
			n, e := strconv.ParseUint(string(h), 10, 64)
			if !ok || e != nil || !intrusionSaveUint(string(h)) || n == 0 || n > 1<<53-1 {
				return out, errors.New("原nft句柄不规范或超限")
			}
			id := kind + ":" + fmtIntrusionObjectIdentity(item) + ":" + string(h)
			if identities[id] {
				return out, errors.New("原nft完整图像句柄重复")
			}
			identities[id] = true
		}
	}
	for i := len(doc["nftables"]) - 1; i >= 0; i-- {
		raw, ok := doc["nftables"][i]["rule"]
		if !ok {
			continue
		}
		item, e := intrusionDuplicateNftItem(raw)
		if e != nil {
			return out, errors.New("原规则对象无法解码")
		}
		family, ok := item["family"].(string)
		if !ok || family != "ip" && family != "ip6" || item["table"] != "filter" || item["chain"] != "f2b-sshd" {
			continue
		}
		expr, ok := item["expr"].([]any)
		if !ok || len(expr) != 3 {
			continue // Strict projection below must still validate this object.
		}
		first, ok := expr[0].(map[string]any)
		if !ok {
			continue
		}
		match, ok := first["match"].(map[string]any)
		if !ok {
			continue
		}
		address, ok := match["right"].(string)
		key := family + ":" + address
		if !ok || !wanted[key] {
			continue
		}
		identity, e := intrusionDuplicateRuleIdentity(item)
		if e != nil {
			return out, e
		}
		counts[key]++
		handle, _ := strconv.ParseUint(string(item["handle"].(json.Number)), 10, 64)
		if original, exists := kept[key]; exists {
			if !bytes.Equal(original, identity) {
				return out, errors.New("重复地址的完整规则行为或元数据不同，未生成删除模型")
			}
			drop[i] = true
			out.Removals = append(out.Removals, intrusionLegacyRuleRemoval{family, address, handle, keptHandle[key]})
		} else {
			kept[key], keptHandle[key] = identity, handle
		}
	}
	allCounts := map[string]int{}
	for key, count := range v4Counts {
		allCounts[key] = count
	}
	for key, count := range v6Counts {
		allCounts[key] = count
	}
	if !reflect.DeepEqual(counts, allCounts) || len(out.Removals) == 0 || len(out.Removals) > intrusionLegacyDuplicateLimit {
		return out, errors.New("原双SAVE与nft重复库存未闭合或删除数量超限")
	}
	projected := make([]map[string]json.RawMessage, 0, len(doc["nftables"])-len(drop))
	for i, object := range doc["nftables"] {
		if !drop[i] {
			projected = append(projected, object)
		}
	}
	out.ProjectedNft, err = json.Marshal(map[string]any{"nftables": projected})
	if err != nil {
		return out, err
	}
	if out.RulesetSHA256, err = intrusionBackendRulesetIdentity(out.ProjectedNft, target, out.IPv4, out.IPv6); err != nil {
		return out, err
	}
	if err = intrusionNftTableKnownAbsent(k.NftTables, target); err != nil {
		return out, err
	}
	out.DirectorySHA256, err = intrusionDirectoryIdentity(k.NftTables, target)
	slices.SortFunc(out.Removals, func(a, b intrusionLegacyRuleRemoval) int {
		if a.Family != b.Family {
			return strings.Compare(a.Family, b.Family)
		}
		if a.Handle < b.Handle {
			return -1
		}
		if a.Handle > b.Handle {
			return 1
		}
		return 0
	})
	return out, err
}

func fmtIntrusionObjectIdentity(item map[string]any) string {
	family, _ := item["family"].(string)
	table, _ := item["table"].(string)
	if name, ok := item["name"].(string); ok && table == "" {
		table = name
	}
	return family + ":" + table
}
