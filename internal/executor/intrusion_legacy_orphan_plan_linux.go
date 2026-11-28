//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"local/panel/internal/core"
)

// A different authority from duplicate removal: this address must be absent
// from the complete CURRENT tickets, and the rule, chain and table must match
// the ORIGINAL guard. Neither an old IP alone nor Retain=0 grants authority.
type intrusionLegacyOrphanRule struct {
	Family             string `json:"family"`
	Address            string `json:"address"`
	Handle             uint64 `json:"handle"`
	TableHandle        uint64 `json:"table_handle"`
	ChainHandle        uint64 `json:"chain_handle"`
	OriginalRuleSHA256 string `json:"original_rule_sha256"`
}
type intrusionLegacyOrphanPlan struct {
	Format                  int                         `json:"format"`
	OriginalRulesetSHA256   string                      `json:"original_ruleset_sha256"`
	OriginalDirectorySHA256 string                      `json:"original_directory_sha256"`
	Removals                []intrusionLegacyOrphanRule `json:"removals"`
}
type intrusionLegacyOrphanObject struct {
	item   map[string]any
	handle uint64
}

// Inspect every original object before projection, including those proposed
// for deletion. Handle duplication must not disappear when an object is cut.
func intrusionLegacyOrphanInventory(raw []byte) (map[string][]map[string]json.RawMessage, map[string]intrusionLegacyOrphanObject, error) {
	var doc map[string][]map[string]json.RawMessage
	if len(raw) == 0 || len(raw) > intrusionLegacySaveBytes || decodeIntrusionNativeJSON(raw, &doc, map[string]bool{"nftables": true}, 30000) != nil || len(doc) != 1 || doc["nftables"] == nil || len(doc["nftables"]) > 4096 {
		return nil, nil, errors.New("旧残留缺完整有界nft图像")
	}
	objects := map[string]intrusionLegacyOrphanObject{}
	seen := map[string]bool{}
	for _, object := range doc["nftables"] {
		if len(object) != 1 {
			return nil, nil, errors.New("旧残留原对象类型不唯一")
		}
		for kind, raw := range object {
			if kind == "metainfo" {
				continue
			}
			item, e := intrusionDuplicateNftItem(raw)
			if e != nil {
				return nil, nil, e
			}
			h, ok := item["handle"].(json.Number)
			n, e := strconv.ParseUint(string(h), 10, 64)
			if !ok || e != nil || !intrusionSaveUint(string(h)) || n == 0 || n > 1<<53-1 {
				return nil, nil, errors.New("旧残留句柄不规范")
			}
			id := kind + ":" + fmtIntrusionObjectIdentity(item) + ":" + string(h)
			if seen[id] {
				return nil, nil, errors.New("旧残留完整图像句柄重复")
			}
			seen[id] = true
			family, _ := item["family"].(string)
			key := ""
			if kind == "table" && item["name"] == "filter" {
				key = family + ":table"
			}
			if kind == "chain" && item["table"] == "filter" && item["name"] == "f2b-sshd" {
				key = family + ":chain"
			}
			if kind == "rule" && item["table"] == "filter" && item["chain"] == "f2b-sshd" {
				key = family + ":rule:" + string(h)
			}
			if key != "" {
				if _, ok := objects[key]; ok {
					return nil, nil, errors.New("旧残留对象身份重复")
				}
				objects[key] = intrusionLegacyOrphanObject{item, n}
			}
		}
	}
	return doc, objects, nil
}

func intrusionLegacyOrphanSave(raw []byte, family string, refs []intrusionLegacyOrphanRule) ([]byte, error) {
	if len(raw) > intrusionLegacySaveBytes {
		return nil, errors.New("旧残留SAVE超限")
	}
	expected := map[string]int{}
	bits, reject := "32", "icmp-port-unreachable"
	if family == "ip6" {
		bits, reject = "128", "icmp6-port-unreachable"
	}
	for _, r := range refs {
		if r.Family == family {
			line := "-A f2b-sshd -s " + r.Address + "/" + bits + " -j REJECT --reject-with " + reject
			expected[line]++
		}
	}
	lines := []string{}
	table := ""
	counts := map[string]int{}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "*") {
			table = strings.TrimPrefix(line, "*")
		}
		if table == "filter" && expected[line] > 0 {
			counts[line]++
		} else {
			lines = append(lines, line)
		}
		if line == "COMMIT" {
			table = ""
		}
	}
	if !reflect.DeepEqual(expected, counts) {
		return nil, errors.New("旧残留双SAVE和确切句柄库存未闭合")
	}
	return []byte(strings.Join(lines, "\n")), nil
}

// Pure model only. All projected bytes remain comparison data. The controller
// must additionally hold original EX/fence/history, current service identity,
// namespace and generation and publish its complete explicit checkpoint.
// This also supports current duplicate bans: their unchanged retain-last
// planner runs AFTER the separately proven orphan projection, in one batch.
func planIntrusionLegacyOrphanRetirement(original, k intrusionBackendKernelObservation, ports []int, current intrusionLiveBanWire, target string) (out intrusionLegacyDuplicatePlan, orphans *intrusionLegacyOrphanPlan, err error) {
	fail := errors.New("旧残留未由原完整归属及当前明确缺失联合证明")
	if target != "f2b-table" || intrusionJournalPorts(ports) != nil {
		return out, nil, fail
	}
	decode := func(w intrusionLiveBanWire) ([]netip.Addr, error) {
		raw, e := json.Marshal(w)
		if e != nil {
			return nil, e
		}
		rows, e := intrusionLiveBansDecode(raw, w.PID, w.ProcessStart)
		if e != nil {
			return nil, e
		}
		ips := []netip.Addr{}
		for _, r := range rows {
			ips = append(ips, r.Address)
		}
		return ips, nil
	}
	oldBans, e := decode(original.CurrentTiming)
	if e != nil {
		return out, nil, e
	}
	bans, e := decode(current)
	if e != nil {
		return out, nil, e
	}
	if original.CurrentTiming.PID == current.PID && original.CurrentTiming.ProcessStart == current.ProcessStart {
		return out, nil, fail
	}
	old4, e := inspectIntrusionLegacySave(original.SaveIPv4, "ip", ports, oldBans, "active")
	if e != nil {
		return out, nil, e
	}
	old6, e := inspectIntrusionLegacySave(original.SaveIPv6, "ip6", ports, oldBans, "active")
	if e != nil {
		return out, nil, e
	}
	originHash, e := intrusionBackendRulesetIdentity(original.NftRuleset, target, old4, old6)
	if e != nil {
		return out, nil, e
	}
	originDir, e := intrusionDirectoryIdentity(original.NftTables, target)
	if e != nil {
		return out, nil, e
	}
	if e = intrusionNftTableKnownAbsent(original.NftTables, target); e != nil {
		return out, nil, e
	}
	_, origin, e := intrusionLegacyOrphanInventory(original.NftRuleset)
	if e != nil {
		return out, nil, e
	}
	doc, objects, e := intrusionLegacyOrphanInventory(k.NftRuleset)
	if e != nil {
		return out, nil, e
	}
	wanted := map[string]bool{}
	for _, ip := range bans {
		wanted[ip.String()] = true
	}
	p := intrusionLegacyOrphanPlan{Format: 1, OriginalRulesetSHA256: originHash, OriginalDirectorySHA256: originDir, Removals: []intrusionLegacyOrphanRule{}}
	projected := []map[string]json.RawMessage{}
	for _, object := range doc["nftables"] {
		raw, present := object["rule"]
		if !present {
			projected = append(projected, object)
			continue
		}
		item, e := intrusionDuplicateNftItem(raw)
		if e != nil {
			return out, nil, e
		}
		family, _ := item["family"].(string)
		expr, _ := item["expr"].([]any)
		if family != "ip" && family != "ip6" || item["table"] != "filter" || item["chain"] != "f2b-sshd" || len(expr) != 3 {
			projected = append(projected, object)
			continue
		}
		first, _ := expr[0].(map[string]any)
		match, _ := first["match"].(map[string]any)
		address, _ := match["right"].(string)
		if wanted[address] {
			projected = append(projected, object)
			continue
		}
		h, _ := item["handle"].(json.Number)
		key := family + ":rule:" + string(h)
		originalRule, ok := origin[key]
		if !ok {
			return out, nil, fail
		}
		ip, e := netip.ParseAddr(address)
		if e != nil || ip.String() != address || ip.Is4In6() || ip.Zone() != "" || ip.Is4() != (family == "ip") {
			return out, nil, fail
		}
		observedIdentity, e := intrusionDuplicateRuleIdentity(item)
		if e != nil {
			return out, nil, e
		}
		originalIdentity, e := intrusionDuplicateRuleIdentity(originalRule.item)
		if e != nil || !bytes.Equal(observedIdentity, originalIdentity) {
			return out, nil, fail
		}
		for _, kind := range []string{"table", "chain"} {
			a, aok := origin[family+":"+kind]
			b, bok := objects[family+":"+kind]
			if !aok || !bok || !reflect.DeepEqual(a, b) {
				return out, nil, fail
			}
		}
		p.Removals = append(p.Removals, intrusionLegacyOrphanRule{family, address, originalRule.handle, origin[family+":table"].handle, origin[family+":chain"].handle, core.Hash(string(originalIdentity))})
	}
	if len(p.Removals) == 0 || len(p.Removals) > intrusionLegacyDuplicateLimit {
		return out, nil, fail
	}
	slices.SortFunc(p.Removals, func(a, b intrusionLegacyOrphanRule) int {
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
	next := k
	next.NftRuleset, e = json.Marshal(map[string]any{"nftables": projected})
	if e != nil {
		return out, nil, e
	}
	next.SaveIPv4, e = intrusionLegacyOrphanSave(k.SaveIPv4, "ip", p.Removals)
	if e != nil {
		return out, nil, e
	}
	next.SaveIPv6, e = intrusionLegacyOrphanSave(k.SaveIPv6, "ip6", p.Removals)
	if e != nil {
		return out, nil, e
	}
	// Reuse the existing strict current and retain-last model, including the
	// complete foreign-policy/handle validation of every remaining object.
	currentObservation := intrusionBackendObservation{Timing: current, SSHPorts: ports}
	currentObservation.Legacy.PID, currentObservation.Legacy.ProcessStart = current.PID, current.ProcessStart
	out, _, e = intrusionRejoinModel(intrusionRejoinImageOf(next), currentObservation, target)
	if e != nil {
		return out, nil, e
	}
	originalUnowned, e := intrusionBackendUnownedNft(original.NftRuleset)
	if e != nil {
		return out, nil, e
	}
	currentUnowned, e := intrusionBackendUnownedNft(out.ProjectedNft)
	if e != nil || originalUnowned != currentUnowned || out.IPv4.UnownedSHA256 != old4.UnownedSHA256 || out.IPv6.UnownedSHA256 != old6.UnownedSHA256 || out.DirectorySHA256 != originDir {
		return out, nil, fail
	}
	if !intrusionLegacyRetirementSetValid(p, out.Removals) {
		return out, nil, fail
	}
	return out, &p, nil
}
