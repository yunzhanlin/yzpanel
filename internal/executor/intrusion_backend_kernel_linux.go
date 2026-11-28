//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

type intrusionBackendKernelObservation struct {
	IPv4            intrusionLegacyKernelScope
	IPv6            intrusionLegacyKernelScope
	SaveIPv4        []byte
	SaveIPv6        []byte
	NftRuleset      []byte
	NftTables       []byte
	RulesetSHA256   string
	DirectorySHA256 string
	CurrentTiming   intrusionLiveBanWire
}

func intrusionNftCounterNumber(value any) bool {
	n, ok := value.(json.Number)
	if !ok {
		return false
	}
	_, err := strconv.ParseUint(string(n), 10, 64)
	return err == nil && string(n) == strings.TrimLeft(string(n), "+") && (string(n) == "0" || !strings.HasPrefix(string(n), "0"))
}

// iptables-nft-save also emits default built-in declarations which need not
// be materialized as nft chains. Positive absence is a no-op only for a known
// built-in identity with ACCEPT, zero rules and zero counters. It never stands
// in for the actual INPUT hook required by current old-chain protection.
func intrusionImplicitSaveChain(scope intrusionLegacyKernelScope, identity string) bool {
	if scope.ChainPolicies[identity] != "ACCEPT" || scope.RuleCounts[identity] != 0 || scope.ChainCounters[identity] != [2]uint64{} {
		return false
	}
	parts := strings.Split(identity, ":")
	if len(parts) != 2 {
		return false
	}
	builtins := map[string][]string{"filter": {"INPUT", "FORWARD", "OUTPUT"}, "nat": {"PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"}, "mangle": {"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"}, "raw": {"PREROUTING", "OUTPUT"}, "security": {"INPUT", "FORWARD", "OUTPUT"}}
	if !slices.Contains(builtins[parts[0]], parts[1]) {
		return false
	}
	return identity != "filter:INPUT" || !scope.ChainPresent && len(scope.CurrentBans) == 0
}

// Complete read-only ruleset comparison. Only positively typed packet/byte
// counters and nft transport metadata are projected out. Unknown policy fields
// remain in the hash, never become executable or are silently discarded.
// SAVE supplies xt match/verdict details that nft's opaque xt JSON omits.
func intrusionBackendRulesetIdentity(raw []byte, target string, v4, v6 intrusionLegacyKernelScope) (string, error) {
	var doc map[string][]map[string]json.RawMessage
	if len(raw) == 0 || len(raw) > intrusionLegacySaveBytes || decodeIntrusionNativeJSON(raw, &doc, map[string]bool{"nftables": true}, 30000) != nil || len(doc) != 1 || doc["nftables"] == nil || len(doc["nftables"]) > 4096 {
		return "", errors.New("完整nft规则集观察缺失、重复或超限")
	}
	projection := []map[string]any{}
	tables := map[string]bool{}
	chains := map[string]bool{}
	chainValues := map[string]map[string]any{}
	ruleCounts := map[string]int{}
	identities := map[string]bool{}
	meta := false
	owned := map[string][]string{"ip": {}, "ip6": {}}
	returns := map[string]int{}
	jumps := map[string]int{}
	for _, object := range doc["nftables"] {
		if len(object) != 1 {
			return "", errors.New("完整nft规则集含不明确对象")
		}
		for kind, data := range object {
			var item map[string]any
			d := json.NewDecoder(bytes.NewReader(data))
			d.UseNumber()
			if d.Decode(&item) != nil || item == nil {
				return "", errors.New("完整nft对象不是有界结构")
			}
			if kind == "metainfo" {
				if meta || len(item) != 3 || item["json_schema_version"] != json.Number("1") {
					return "", errors.New("nft传输元数据未知或重复")
				}
				for _, key := range []string{"version", "release_name"} {
					value, ok := item[key].(string)
					if !ok || len(value) == 0 || len(value) > 128 || strings.ContainsAny(value, "\r\n\x00") {
						return "", errors.New("nft传输版本不完整")
					}
				}
				meta = true
				continue
			}
			if !slices.Contains([]string{"table", "chain", "rule", "set", "map", "flowtable", "counter", "quota", "ct helper", "ct timeout", "ct expectation", "limit", "synproxy", "secmark"}, kind) {
				return "", errors.New("完整nft规则集含未支持对象，未忽略")
			}
			family, ok := item["family"].(string)
			if !ok || !slices.Contains([]string{"ip", "ip6", "inet", "arp", "bridge", "netdev"}, family) {
				return "", errors.New("完整nft对象地址族未知")
			}
			table := ""
			if kind == "table" {
				table, ok = item["name"].(string)
			} else {
				table, ok = item["table"].(string)
			}
			if !ok || !intrusionNftName(table) {
				return "", errors.New("完整nft对象表身份未知")
			}
			handle, ok := item["handle"].(json.Number)
			if !ok || !intrusionSaveUint(string(handle)) || handle == "0" {
				return "", errors.New("完整nft对象句柄未知")
			}
			identity := kind + ":" + family + ":" + table + ":" + string(handle)
			if identities[identity] {
				return "", errors.New("完整nft对象句柄重复")
			}
			identities[identity] = true
			if kind == "table" {
				if tables[family+":"+table] || family == "inet" && table == target {
					return "", errors.New("目标nft表已有对象或原表声明重复")
				}
				tables[family+":"+table] = true
			} else if !tables[family+":"+table] {
				return "", errors.New("完整nft对象缺少原表声明")
			}
			if kind == "chain" {
				name, ok := item["name"].(string)
				if !ok || !intrusionNftName(name) || chains[family+":"+table+":"+name] {
					return "", errors.New("完整nft链身份未知或重复")
				}
				chains[family+":"+table+":"+name] = true
				chainValues[family+":"+table+":"+name] = item
			}
			if kind != "table" && kind != "rule" {
				name, ok := item["name"].(string)
				if !ok || !intrusionNftName(name) {
					return "", errors.New("完整nft对象名称未知")
				}
			}
			if kind == "rule" {
				chain, ok := item["chain"].(string)
				if !ok || !chains[family+":"+table+":"+chain] {
					return "", errors.New("完整nft规则缺少原链声明")
				}
				ruleCounts[family+":"+table+":"+chain]++
				expressions, ok := item["expr"].([]any)
				if !ok || len(expressions) == 0 || len(expressions) > 128 {
					return "", errors.New("完整nft规则表达式缺失或超限")
				}
				for _, expression := range expressions {
					part, ok := expression.(map[string]any)
					if !ok || len(part) != 1 {
						return "", errors.New("nft表达式类型不明确")
					}
					if counter, present := part["counter"]; present {
						values, ok := counter.(map[string]any)
						if !ok {
							return "", errors.New("nft计数器类型未知")
						}
						if len(values) == 2 && intrusionNftCounterNumber(values["packets"]) && intrusionNftCounterNumber(values["bytes"]) {
							part["counter"] = map[string]any{}
						} else {
							name, named := values["name"].(string)
							if len(values) != 1 || !named || !intrusionNftName(name) {
								return "", errors.New("nft计数器有未知字段，未忽略")
							}
						}
					}
					for _, verb := range []string{"jump", "goto"} {
						if ref, ok := part[verb].(map[string]any); ok && ref["target"] == "f2b-sshd" && table == "filter" && (family == "ip" || family == "ip6") {
							if verb != "jump" || chain != "INPUT" || len(ref) != 1 {
								return "", errors.New("旧链有未知nft引用或来源")
							}
							jumps[family]++
						}
					}
				}
				if table == "filter" && chain == "f2b-sshd" && (family == "ip" || family == "ip6") {
					if len(item) != 5 {
						return "", errors.New("旧nft链规则含附加元数据")
					}
					if len(expressions) == 2 {
						last, ok := expressions[1].(map[string]any)
						if !ok || len(last) != 1 {
							return "", errors.New("旧nft返回规则未知")
						}
						value, present := last["return"]
						if !present || value != nil {
							return "", errors.New("旧nft链缺少唯一返回规则")
						}
						returns[family]++
					} else if len(expressions) == 3 {
						first, ok := expressions[0].(map[string]any)
						if !ok || len(first) != 1 {
							return "", errors.New("旧nft地址匹配未知")
						}
						match, ok := first["match"].(map[string]any)
						if !ok || len(match) != 3 || match["op"] != "==" {
							return "", errors.New("旧nft地址匹配语义未知")
						}
						left, ok := match["left"].(map[string]any)
						if !ok || len(left) != 1 {
							return "", errors.New("旧nft地址来源未知")
						}
						payload, ok := left["payload"].(map[string]any)
						if !ok || len(payload) != 2 || payload["protocol"] != family || payload["field"] != "saddr" {
							return "", errors.New("旧nft地址族匹配未知")
						}
						label, ok := match["right"].(string)
						ip, err := netip.ParseAddr(label)
						if !ok || err != nil || ip.String() != label || ip.Is4In6() || ip.Zone() != "" || ip.Is4() != (family == "ip") {
							return "", errors.New("旧nft地址不是规范完整单地址")
						}
						last, ok := expressions[2].(map[string]any)
						if !ok || len(last) != 1 {
							return "", errors.New("旧nft拒绝目标未知")
						}
						xt, ok := last["xt"].(map[string]any)
						if !ok || len(xt) != 2 || xt["type"] != "target" || xt["name"] != "REJECT" {
							return "", errors.New("旧nft目标并非已核对的REJECT扩展")
						}
						owned[family] = append(owned[family], label)
					} else {
						return "", errors.New("旧nft受管规则结构未知")
					}
					middle := 0
					if len(expressions) == 3 {
						middle = 1
					}
					part, ok := expressions[middle].(map[string]any)
					if !ok || part["counter"] == nil {
						return "", errors.New("旧nft规则不是完整stock计数/匹配结构")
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
			projection = append(projection, map[string]any{kind: item})
		}
	}
	if !meta && len(doc["nftables"]) != 0 {
		return "", errors.New("完整nft规则集缺少传输版本")
	}
	for _, scope := range []intrusionLegacyKernelScope{v4, v6} {
		for _, table := range scope.DeclaredTables {
			if !tables[scope.Family+":"+table] {
				return "", errors.New("完整nft规则集缺少SAVE中已声明的表")
			}
		}
		for chain, policy := range scope.ChainPolicies {
			key := scope.Family + ":" + chain
			value, exists := chainValues[key]
			if !exists {
				if intrusionImplicitSaveChain(scope, chain) {
					continue
				}
				return "", errors.New("SAVE中非空、非默认或受管的链在完整nft中缺失")
			}
			if ruleCounts[key] != scope.RuleCounts[chain] {
				return "", errors.New("完整nft规则集与SAVE链或规则数量不一致")
			}
			if policy != "-" && value["policy"] != strings.ToLower(policy) {
				return "", errors.New("完整nft与SAVE的基础链策略不一致")
			}
		}
		present := chains[scope.Family+":filter:f2b-sshd"]
		if present {
			input := chainValues[scope.Family+":filter:INPUT"]
			own := chainValues[scope.Family+":filter:f2b-sshd"]
			if input["type"] != "filter" || input["hook"] != "input" || input["prio"] != json.Number("0") || len(own) != 4 {
				return "", errors.New("旧nft基础链钩子、优先级或受管链身份被修改")
			}
		}
		slices.Sort(owned[scope.Family])
		if present != scope.ChainPresent || !slices.Equal(owned[scope.Family], scope.CurrentBans) && scope.State != "retired" || present && (returns[scope.Family] != 1 || jumps[scope.Family] != 1) || !present && (returns[scope.Family] != 0 || jumps[scope.Family] != 0) {
			return "", errors.New("nft完整规则集与两族SAVE的旧保护范围不一致")
		}
	}
	canonical, err := json.Marshal(projection)
	if err != nil {
		return "", err
	}
	return core.Hash(string(canonical)), nil
}

func intrusionBackendStaticObservationEqual(original, current intrusionBackendObservation) bool {
	original.Timing = intrusionLiveBanWire{}
	current.Timing = intrusionLiveBanWire{}
	return reflect.DeepEqual(original, current)
}

// Read only, with no retry and no mutation authority. The held original lock
// and immutable preparation are checked before/after independent observations.
// Current live bans may differ from historical prepared bans; historical IPs
// never become kernel input. Drift DURING this sampling rejects the observation.
func (s *Service) readIntrusionBackendKernel(ctx context.Context, lock *os.File, plan intrusionBackendPlan, raw []byte) (intrusionBackendKernelObservation, error) {
	var out intrusionBackendKernelObservation
	if s.Config.Inspect == nil {
		return out, errors.New("内核完整检查缺少固定只读执行器")
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := s.intrusionJournalRequireLock(lock); err != nil {
		return out, err
	}
	stored, original, err := s.intrusionBackendPlanRead(plan.ID)
	if err != nil || !bytes.Equal(original, raw) || !reflect.DeepEqual(stored, plan) {
		return out, errors.New("内核检查没有绑定原完整准备计划")
	}
	if err = s.intrusionJournalRequireClosed(); err != nil {
		return out, err
	}
	boot, err := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
	if err != nil || string(boot) != plan.BootID+"\n" {
		return out, errors.New("原内核检查启动身份改变")
	}
	before, err := s.observeIntrusionBackend(ctx)
	if err != nil || !intrusionBackendStaticObservationEqual(plan.Observation, before) {
		return out, errors.New("原准备静态配置、进程或SSH已改变")
	}
	out, err = s.sampleIntrusionBackendKernelPair(ctx, plan, before)
	if err != nil {
		return out, err
	}
	if err = s.intrusionJournalRequireLock(lock); err != nil {
		return out, err
	}
	if err = s.intrusionJournalRequireClosed(); err != nil {
		return out, err
	}
	_, again, err := s.intrusionBackendPlanRead(plan.ID)
	nowBoot, bootErr := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
	if err != nil || bootErr != nil || !bytes.Equal(again, raw) || !bytes.Equal(nowBoot, boot) {
		return out, errors.New("内核检查结束时原计划或启动身份改变")
	}
	return out, nil
}

// Shared READ-ONLY paired kernel qualification. Callers separately bind either
// the original closed preparation or the original pending recovery records.
// It grants no mutation, identity adoption, restart or historical replay.
func (s *Service) readIntrusionBackendKernelSample(ctx context.Context, target string) (intrusionBackendKernelObservation, error) {
	sample, err := s.readIntrusionBackendLegacySaves(ctx)
	if err != nil {
		return sample, err
	}
	sample.NftTables, err = s.readIntrusionBackendKernelCommand(ctx, "/usr/sbin/nft", "-j", "list", "tables")
	if err != nil {
		return sample, err
	}
	if err = intrusionNftTableKnownAbsent(sample.NftTables, target); err != nil {
		return sample, err
	}
	sample.NftRuleset, err = s.readIntrusionBackendKernelCommand(ctx, "/usr/sbin/nft", "-j", "list", "ruleset")
	return sample, err
}

func (s *Service) readIntrusionBackendKernelCommand(ctx context.Context, program string, args ...string) ([]byte, error) {
	if s.Config.Inspect == nil || ctx.Err() != nil {
		return nil, errors.New("完整内核采样缺只读执行器或已取消")
	}
	bounded, done := context.WithTimeout(ctx, 8*time.Second)
	defer done()
	text, err := s.Config.Inspect(bounded, program, args...)
	if err != nil || bounded.Err() != nil {
		return nil, errors.New("内核只读观察未完成，未重试或执行系统变更")
	}
	return []byte(text), nil
}

func (s *Service) readIntrusionBackendLegacySaves(ctx context.Context) (intrusionBackendKernelObservation, error) {
	var sample intrusionBackendKernelObservation
	for _, family := range []string{"ip", "ip6"} {
		program := "/usr/sbin/iptables-save"
		if family == "ip6" {
			program = "/usr/sbin/ip6tables-save"
		}
		version, err := s.readIntrusionBackendKernelCommand(ctx, program, "-V")
		if err != nil {
			return sample, err
		}
		if err = intrusionLegacySaveVersion(string(version), family); err != nil {
			return sample, err
		}
		save, err := s.readIntrusionBackendKernelCommand(ctx, program)
		if err != nil {
			return sample, err
		}
		if family == "ip" {
			sample.SaveIPv4 = save
		} else {
			sample.SaveIPv6 = save
		}
	}
	return sample, nil
}

func (s *Service) sampleIntrusionBackendKernelPair(ctx context.Context, plan intrusionBackendPlan, before intrusionBackendObservation) (out intrusionBackendKernelObservation, err error) {
	if s.Config.Inspect == nil || ctx.Err() != nil {
		return out, errors.New("完整成对内核观察缺少只读执行器或已取消")
	}
	sample := func() (intrusionBackendKernelObservation, error) {
		return s.readIntrusionBackendKernelSample(ctx, plan.TargetPolicy.Table)
	}
	first, err := sample()
	if err != nil {
		return out, err
	}
	second, err := sample()
	if err != nil {
		return out, err
	}
	after, err := s.observeIntrusionBackend(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		return out, errors.New("内核观察期间原运行状态或封禁计时改变，未接受混合状态")
	}
	timing, _ := json.Marshal(before.Timing)
	rows, err := intrusionLiveBansDecode(timing, before.Legacy.PID, before.Legacy.ProcessStart)
	if err != nil {
		return out, err
	}
	bans := make([]netip.Addr, 0, len(rows))
	for _, row := range rows {
		bans = append(bans, row.Address)
	}
	qualify := func(sample *intrusionBackendKernelObservation) error {
		var err error
		sample.DirectorySHA256, err = intrusionDirectoryIdentity(sample.NftTables, plan.TargetPolicy.Table)
		if err != nil {
			return err
		}
		sample.IPv4, err = inspectIntrusionLegacySave(sample.SaveIPv4, "ip", before.SSHPorts, bans, "active")
		if err != nil {
			return err
		}
		sample.IPv6, err = inspectIntrusionLegacySave(sample.SaveIPv6, "ip6", before.SSHPorts, bans, "active")
		if err != nil {
			return err
		}
		sample.RulesetSHA256, err = intrusionBackendRulesetIdentity(sample.NftRuleset, plan.TargetPolicy.Table, sample.IPv4, sample.IPv6)
		return err
	}
	if err = qualify(&first); err != nil {
		return out, err
	}
	if err = qualify(&second); err != nil {
		return out, err
	}
	if first.IPv4.PolicySHA256 != second.IPv4.PolicySHA256 || first.IPv6.PolicySHA256 != second.IPv6.PolicySHA256 || first.RulesetSHA256 != second.RulesetSHA256 || first.DirectorySHA256 != second.DirectorySHA256 {
		return out, errors.New("完整内核策略在只读观察期间改变，未重试或忽略未知字段")
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	second.CurrentTiming = before.Timing
	return second, nil
}
