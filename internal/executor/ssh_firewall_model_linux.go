//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"
)

func validateSSHFirewall(v core.FirewallConfig) error {
	if v.Revision < 1 || len(v.Rules) > 100 || (v.DefaultAction != "accept" && v.DefaultAction != "drop") {
		return errors.New("面板防火墙配置无效")
	}
	ids := map[string]bool{}
	for _, r := range v.Rules {
		prefix, err := netip.ParsePrefix(r.Source)
		if err != nil || prefix.Masked().String() != r.Source || r.Protocol != "tcp" && r.Protocol != "udp" || r.Action != "accept" && r.Action != "drop" || r.PortFrom < 1 || r.PortTo > 65535 || r.PortTo < r.PortFrom || !core.ValidID(r.ID) || ids[r.ID] || !utf8.ValidString(r.Name) || len([]rune(r.Name)) < 1 || len([]rune(r.Name)) > 40 {
			return errors.New("面板防火墙规则无效")
		}
		ids[r.ID] = true
	}
	return nil
}

type sshNFTObject map[string]any

func sshNFTMatch(left, right any, op string) map[string]any {
	return map[string]any{"match": map[string]any{"op": op, "left": left, "right": right}}
}

func sshFirewallObjects(v core.FirewallConfig, ports []int) ([]sshNFTObject, error) {
	if err := validateSSHFirewall(v); err != nil {
		return nil, err
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, errors.New("SSH 防火墙端口无效")
		}
	}
	policy := "accept"
	if v.Enabled {
		policy = v.DefaultAction
	}
	objects := []sshNFTObject{
		{"table": map[string]any{"family": "inet", "name": "panel"}},
		{"chain": map[string]any{"family": "inet", "table": "panel", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": policy}},
	}
	rule := func(comment string, expr ...any) {
		objects = append(objects, sshNFTObject{"rule": map[string]any{"family": "inet", "table": "panel", "chain": "input", "comment": comment, "expr": expr}})
	}
	accept := map[string]any{"accept": nil}
	rule("panel rescue loopback", sshNFTMatch(map[string]any{"meta": map[string]any{"key": "iifname"}}, "lo", "=="), accept)
	rule("panel established traffic", sshNFTMatch(map[string]any{"ct": map[string]any{"key": "state"}}, []string{"established", "related"}, "in"), accept)
	rule("panel network control", sshNFTMatch(map[string]any{"meta": map[string]any{"key": "l4proto"}}, map[string]any{"set": []string{"icmp", "ipv6-icmp"}}, "=="), accept)
	all := uniquePorts(append([]int{22, 80, 443, 19443}, ports...))
	slices.Sort(all)
	rule("panel fixed access ports", sshNFTMatch(map[string]any{"payload": map[string]any{"protocol": "tcp", "field": "dport"}}, map[string]any{"set": all}, "=="), accept)
	if v.Enabled {
		for _, r := range v.Rules {
			if !r.Enabled {
				continue
			}
			prefix, _ := netip.ParsePrefix(r.Source)
			protocol := "ip"
			if prefix.Addr().Is6() {
				protocol = "ip6"
			}
			var address any = map[string]any{"prefix": map[string]any{"addr": prefix.Addr().String(), "len": prefix.Bits()}}
			if prefix.Bits() == prefix.Addr().BitLen() {
				address = prefix.Addr().String()
			}
			var port any = r.PortFrom
			if r.PortTo != r.PortFrom {
				port = map[string]any{"range": []int{r.PortFrom, r.PortTo}}
			}
			comment := strings.NewReplacer("\\", "_", "\"", "_", "\n", " ", "\r", " ").Replace(r.Name)
			rule(comment, sshNFTMatch(map[string]any{"payload": map[string]any{"protocol": protocol, "field": "saddr"}}, address, "=="), sshNFTMatch(map[string]any{"payload": map[string]any{"protocol": r.Protocol, "field": "dport"}}, port, "=="), map[string]any{r.Action: nil})
		}
	}
	return objects, nil
}

// Ignore only kernel-assigned top-level handles and the CLI's metainfo. Extra
// chains, rules, sets, expressions, verdicts and comments remain significant.
func canonicalSSHFirewall(raw []byte) (string, error) {
	if len(raw) > 256*1024 {
		return "", errors.New("防火墙状态超过完整核对范围")
	}
	var document struct {
		Nftables []sshNFTObject `json:"nftables"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(&document); err != nil {
		return "", err
	}
	if d.Decode(new(any)) != io.EOF {
		return "", errors.New("防火墙状态尾部异常")
	}
	var objects []sshNFTObject
	for _, object := range document.Nftables {
		if len(object) != 1 {
			return "", errors.New("防火墙状态对象结构异常")
		}
		for kind, value := range object {
			if kind == "metainfo" {
				continue
			}
			if kind != "table" && kind != "chain" && kind != "rule" {
				return "", errors.New("面板防火墙包含不受管对象")
			}
			body, ok := value.(map[string]any)
			if !ok {
				return "", errors.New("防火墙状态对象无效")
			}
			if body["family"] != "inet" || kind == "table" && body["name"] != "panel" || kind != "table" && body["table"] != "panel" {
				return "", errors.New("防火墙状态越界")
			}
			delete(body, "handle")
			objects = append(objects, sshNFTObject{kind: body})
		}
	}
	if len(objects) < 2 || len(objects) > 106 {
		return "", errors.New("面板防火墙对象数量无效")
	}
	encoded, _ := json.Marshal(objects)
	return string(encoded), nil
}

func expectedSSHFirewall(v core.FirewallConfig, ports []int) (string, error) {
	objects, err := sshFirewallObjects(v, ports)
	if err != nil {
		return "", err
	}
	raw, _ := json.Marshal(objects)
	return string(raw), nil
}

func (s *Service) readSSHFirewall(ctx context.Context) (string, bool, error) {
	raw, err := s.Config.Inspect(ctx, "/usr/sbin/nft", "-j", "list", "table", "inet", "panel")
	if err == nil {
		value, err := canonicalSSHFirewall([]byte(raw))
		return value, true, err
	}
	// Failure to inspect an existing table is not an inactive firewall.
	tables, e := s.Config.Inspect(ctx, "/usr/sbin/nft", "-j", "list", "tables")
	if e != nil {
		return "", false, errors.New("无法完整读取面板防火墙")
	}
	var document struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal([]byte(tables), &document) != nil {
		return "", false, errors.New("防火墙表列表无效")
	}
	for _, item := range document.Nftables {
		if table, ok := item["table"]; ok {
			var value struct {
				Family string `json:"family"`
				Name   string `json:"name"`
			}
			if json.Unmarshal(table, &value) != nil {
				return "", false, errors.New("防火墙表信息无效")
			}
			if value.Family == "inet" && value.Name == "panel" {
				return "", false, errors.New("面板防火墙存在但不可核对")
			}
		}
	}
	return "", false, nil
}
