//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"

	"local/panel/internal/core"
)

type intrusionBackendPhaseKernel struct {
	Phase            string
	OldIPv4, OldIPv6 intrusionLegacyKernelScope
	TargetPresent    bool
	TargetBans       []netip.Addr
	OldUnownedSHA256 string
	TargetSHA256     string
	targetImage      []byte // Same second complete sample; never replay input.
}

// Split only the exact inet target. The remaining COMPLETE document still
// passes the strict SAVE/nft validator; no unknown object is silently omitted.
func intrusionBackendSplitNft(raw []byte, target string, directory bool) ([]byte, []byte, bool, error) {
	var doc map[string][]map[string]json.RawMessage
	if len(raw) == 0 || len(raw) > intrusionLegacySaveBytes || decodeIntrusionNativeJSON(raw, &doc, map[string]bool{"nftables": true}, 30000) != nil || len(doc) != 1 || len(doc["nftables"]) > 4096 {
		return nil, nil, false, errors.New("旧动作阶段的完整nft文档未知或超限")
	}
	other, own := []map[string]json.RawMessage{}, []map[string]json.RawMessage{}
	present := false
	hasTargetObject := false
	for _, object := range doc["nftables"] {
		if len(object) != 1 {
			return nil, nil, false, errors.New("旧动作阶段nft对象不唯一")
		}
		for kind, data := range object {
			if kind == "metainfo" {
				other = append(other, object)
				own = append(own, object)
				continue
			}
			var item struct{ Family, Table, Name string }
			if json.Unmarshal(data, &item) != nil {
				return nil, nil, false, errors.New("旧动作阶段nft对象格式未知")
			}
			if directory && kind != "table" {
				return nil, nil, false, errors.New("nft表目录含非表对象")
			}
			name := item.Table
			if kind == "table" {
				name = item.Name
			}
			if item.Family == "inet" && name == target {
				hasTargetObject = true
				if kind == "table" {
					if present {
						return nil, nil, false, errors.New("目标表声明重复")
					}
					present = true
				}
				own = append(own, object)
			} else {
				other = append(other, object)
			}
		}
	}
	if hasTargetObject && !present {
		return nil, nil, false, errors.New("目标nft对象缺少完整表声明")
	}
	a, err := json.Marshal(map[string]any{"nftables": other})
	if err != nil {
		return nil, nil, false, err
	}
	b, err := json.Marshal(map[string]any{"nftables": own})
	return a, b, present, err
}

// Called only AFTER validating this entire remaining document against SAVE.
// Remove exactly the previously validated legacy chain, its rules and INPUT
// reference, then compare every other policy/handle/unknown field. Only typed
// counters and transport metadata are normalized, just as in pre-admission.
func intrusionBackendUnownedNft(raw []byte) (string, error) {
	var doc map[string][]map[string]map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&doc) != nil {
		return "", errors.New("完整nft策略无法投影")
	}
	out := []map[string]map[string]any{}
	for _, object := range doc["nftables"] {
		for kind, item := range object {
			if kind == "metainfo" {
				continue
			}
			family, _ := item["family"].(string)
			legacy := (family == "ip" || family == "ip6") && item["table"] == "filter"
			if legacy && kind == "chain" && item["name"] == "f2b-sshd" {
				continue
			}
			if legacy && kind == "rule" {
				if item["chain"] == "f2b-sshd" {
					continue
				}
				jump := false
				for _, expression := range item["expr"].([]any) {
					part := expression.(map[string]any)
					if ref, ok := part["jump"].(map[string]any); ok && ref["target"] == "f2b-sshd" {
						jump = true
					}
				}
				if jump {
					continue
				}
			}
			if kind == "rule" {
				for _, expression := range item["expr"].([]any) {
					part := expression.(map[string]any)
					if v, ok := part["counter"].(map[string]any); ok && len(v) == 2 && intrusionNftCounterNumber(v["packets"]) && intrusionNftCounterNumber(v["bytes"]) {
						part["counter"] = map[string]any{}
					}
				}
			}
			if kind == "counter" {
				known := true
				for key := range item {
					if !slices.Contains([]string{"family", "table", "name", "handle", "packets", "bytes", "comment"}, key) {
						known = false
					}
				}
				if known && intrusionNftCounterNumber(item["packets"]) && intrusionNftCounterNumber(item["bytes"]) {
					delete(item, "packets")
					delete(item, "bytes")
				}
			}
			out = append(out, object)
		}
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return core.Hash(string(encoded)), nil
}

func intrusionBackendTargetBans(raw []byte, p intrusionManagedPolicy, current []netip.Addr) ([]netip.Addr, error) {
	var doc map[string][]map[string]map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return nil, errors.New("目标表不是完整文档")
	}
	seen := map[netip.Addr]bool{}
	out := []netip.Addr{}
	tables := 0
	for _, object := range doc["nftables"] {
		for kind, item := range object {
			if kind == "metainfo" {
				continue
			}
			switch kind {
			case "table":
				if !intrusionNftObjectKeys(item, []string{"family", "name", "handle"}) || item["family"] != "inet" || item["name"] != p.Table {
					return nil, errors.New("目标表存在未知字段或身份")
				}
				tables++
			case "chain":
				if item["name"] != p.Chain || !intrusionNftObjectKeys(item, []string{"family", "table", "name", "handle", "type", "hook", "prio", "policy"}) {
					return nil, errors.New("新目标表含额外链或未知字段")
				}
			case "rule":
				if item["chain"] != p.Chain {
					return nil, errors.New("新目标表含外部规则")
				}
			case "set":
				name, _ := item["name"].(string)
				if name != p.IPv4Set && name != p.IPv6Set {
					return nil, errors.New("新目标表含外部集合")
				}
				if values, exists := item["elem"]; exists {
					rows, ok := values.([]any)
					if !ok || len(rows) > 512 {
						return nil, errors.New("新目标集合不是有界单地址")
					}
					for _, row := range rows {
						label, ok := row.(string)
						ip, err := netip.ParseAddr(label)
						if !ok || err != nil || ip.String() != label || ip.Is4In6() || ip.Zone() != "" || seen[ip] || !slices.Contains(current, ip) || ip.Is4() != (name == p.IPv4Set) {
							return nil, errors.New("目标集合包含非当前封禁或未知地址")
						}
						seen[ip] = true
						out = append(out, ip)
					}
				}
			default:
				return nil, errors.New("新目标表含未知对象，未接管")
			}
		}
	}
	if tables != 1 {
		return nil, errors.New("新目标表声明不完整")
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	if _, err := inspectIntrusionNftScope(raw, intrusionPolicyScope(p, out)); err != nil && !(len(out) == 0 && errors.Is(err, errIntrusionNftScopeAbsent)) {
		return nil, err
	}
	return out, nil
}

// A pure, phase-specific CURRENT kernel check. A success does not authorize a
// dispatch or make an interrupted migration recovered. Callers still need the
// original lock/guard, full runtime/config CAS, paired sampling and independent
// recovery. In particular "staged" can be incomplete and may NEVER retire old.
func inspectIntrusionBackendPhaseKernel(g intrusionBackendGuard, save4, save6, ruleset, directory []byte, current []netip.Addr, phase string) (intrusionBackendPhaseKernel, error) {
	out := intrusionBackendPhaseKernel{Phase: phase}
	raw, err := intrusionBackendGuardEncode(g)
	if err != nil {
		return out, err
	}
	if _, err = intrusionBackendGuardDecode(raw); err != nil {
		return out, err
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return out, err
	}
	oldState := "active"
	if phase == "retired" || phase == "persisted" {
		oldState = "retired"
	} else if phase != "staged" && phase != "covered" {
		return out, errors.New("旧动作内核阶段不是固定状态")
	}
	out.OldIPv4, err = inspectIntrusionLegacySave(save4, "ip", p.Observation.SSHPorts, current, oldState)
	if err != nil {
		return out, err
	}
	out.OldIPv6, err = inspectIntrusionLegacySave(save6, "ip6", p.Observation.SSHPorts, current, oldState)
	if err != nil {
		return out, err
	}
	if out.OldIPv4.UnownedSHA256 != g.Kernel.IPv4.UnownedSHA256 || out.OldIPv6.UnownedSHA256 != g.Kernel.IPv6.UnownedSHA256 {
		return out, errors.New("旧作用域之外的SAVE策略改变，未覆盖")
	}
	other, target, present, err := intrusionBackendSplitNft(ruleset, p.TargetPolicy.Table, false)
	if err != nil {
		return out, err
	}
	oldDir, _, dirPresent, err := intrusionBackendSplitNft(directory, p.TargetPolicy.Table, true)
	if err != nil || present != dirPresent {
		return out, errors.New("目标表在完整规则集和目录中不一致")
	}
	if _, err = intrusionBackendRulesetIdentity(other, p.TargetPolicy.Table, out.OldIPv4, out.OldIPv6); err != nil {
		return out, err
	}
	digest, err := intrusionDirectoryIdentity(oldDir, p.TargetPolicy.Table)
	if err != nil || digest != g.Kernel.DirectorySHA256 {
		return out, errors.New("非目标nft目录改变")
	}
	before, err := intrusionBackendUnownedNft(g.Kernel.NftRuleset)
	if err != nil {
		return out, err
	}
	out.OldUnownedSHA256, err = intrusionBackendUnownedNft(other)
	if err != nil || before != out.OldUnownedSHA256 {
		return out, errors.New("旧作用域之外的完整nft策略或句柄改变")
	}
	out.TargetPresent = present
	if present {
		out.targetImage = bytes.Clone(target)
		out.TargetBans, err = intrusionBackendTargetBans(target, p.TargetPolicy, current)
		if err != nil {
			return out, err
		}
		out.TargetSHA256, err = intrusionNftObservedPolicyIdentity(target, intrusionPolicyScope(p.TargetPolicy, out.TargetBans), len(out.TargetBans) == 0)
		if err != nil {
			return out, err
		}
	} else {
		if err = intrusionNftTableKnownAbsent(directory, p.TargetPolicy.Table); err != nil {
			return out, err
		}
		out.TargetBans = []netip.Addr{}
	}
	wanted := slices.Clone(current)
	slices.SortFunc(wanted, func(a, b netip.Addr) int { return a.Compare(b) })
	if phase != "staged" && !slices.Equal(out.TargetBans, wanted) {
		return out, errors.New("目标尚未覆盖全部当前封禁，不能退出旧动作或提交")
	}
	return out, nil
}
