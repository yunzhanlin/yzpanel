package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/wafgeo"
)

const networkPath = "/etc/panel/firewall-network.json"

type networkSnapshot struct {
	Policy    core.NetworkPolicy `json:"policy"`
	Protected []int              `json:"protected"`
}

// A subsequent SSH or panel port change must not move management behind a
// redirect or a regional drop that predates that port.
func (s *Service) networkPortGuard(ports ...int) error {
	if s.Config.SystemRoot != "/" {
		return nil
	}
	n, err := networkRead()
	if err != nil {
		return err
	}
	for _, port := range ports {
		if port == 0 || port == 22 || port == 19443 || slices.Contains(n.Protected, port) {
			continue
		}
		for _, f := range n.Policy.Forwards {
			if f.Enabled && f.Protocol == "tcp" && (f.Port == port || f.Target == "" && f.Destination == port) {
				return errors.New("管理端口与端口转发冲突，请先调整转发规则")
			}
		}
		for _, b := range n.Policy.Blocks {
			if !b.Enabled || b.Protocol == "udp" {
				continue
			}
			for _, part := range strings.Split(b.Ports, ",") {
				a, z, span := strings.Cut(part, "-")
				lo, _ := strconv.Atoi(a)
				hi := lo
				if span {
					hi, _ = strconv.Atoi(z)
				}
				if part == "*" || port >= lo && port <= hi {
					return errors.New("管理端口在地区封禁范围内，请先调整地区规则")
				}
			}
		}
	}
	return nil
}

func networkLocalAddress(ip netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true
	}
	for _, a := range addrs {
		if p, e := netip.ParsePrefix(a.String()); e == nil && p.Addr().Unmap() == ip {
			return true
		}
	}
	return false
}

func networkRead() (networkSnapshot, error) {
	var n networkSnapshot
	b, e := os.ReadFile(networkPath)
	if os.IsNotExist(e) {
		return n, nil
	}
	if e != nil || len(b) > 32768 || json.Unmarshal(b, &n) != nil || n.Policy.Validate() != nil {
		return n, errors.New("无法核对原网络策略")
	}
	return n, nil
}

func networkRender(n networkSnapshot) (string, string, error) {
	p := n.Policy
	if err := p.Validate(); err != nil {
		return "", "", err
	}
	ports := []int{22, 19443}
	for _, port := range n.Protected {
		if port > 0 && port <= 65535 {
			ports = append(ports, port)
		}
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	var labels []string
	for _, v := range ports {
		labels = append(labels, strconv.Itoa(v))
	}
	var defs, filter, nat, post, summary strings.Builder
	fmt.Fprintf(&summary, "管理保护端口 TCP %s\n", strings.Join(labels, ", "))
	remaining := 250000
	for i, b := range p.Blocks {
		if !b.Enabled {
			continue
		}
		v4, v6, e := wafgeo.FirewallRanges(b.Places, remaining)
		if e != nil {
			return "", "", e
		}
		remaining -= len(v4) + len(v6)
		fmt.Fprintf(&summary, "封禁 #%d · %s %s · IPv4 %d 段 / IPv6 %d 段\n", i+1, b.Protocol, b.Ports, len(v4), len(v6))
		for family, rows := range [][]string{v4, v6} {
			if len(rows) == 0 {
				continue
			}
			addr, kind := "ip", "ipv4_addr"
			if family == 1 {
				addr, kind = "ip6", "ipv6_addr"
			}
			name := fmt.Sprintf("zone%d_%d", i, family)
			fmt.Fprintf(&defs, " set %s { type %s; flags interval; elements = { %s } }\n", name, kind, strings.Join(rows, ", "))
			for _, proto := range []string{"tcp", "udp"} {
				if b.Protocol != "both" && b.Protocol != proto {
					continue
				}
				match := "meta l4proto " + proto
				if b.Ports != "*" {
					match = proto + " dport { " + b.Ports + " }"
				}
				fmt.Fprintf(&filter, "  %s saddr @%s %s drop\n", addr, name, match)
			}
		}
	}
	for _, f := range p.Forwards {
		if !f.Enabled {
			continue
		}
		if f.Protocol == "tcp" && (slices.Contains(ports, f.Port) || slices.Contains(ports, f.Destination) || f.Port == 80 || f.Port == 443) {
			return "", "", errors.New("不能转发管理端口或占用网站入口")
		}
		target := "redirect to :" + strconv.Itoa(f.Destination)
		if f.Target != "" {
			target = fmt.Sprintf("dnat ip to %s:%d", f.Target, f.Destination)
			fmt.Fprintf(&post, "  ct status dnat ip saddr %s ip daddr %s %s dport %d ct original proto-dst %d masquerade\n", f.Source, f.Target, f.Protocol, f.Destination, f.Port)
		}
		fmt.Fprintf(&nat, "  ip saddr %s %s dport %d %s\n", f.Source, f.Protocol, f.Port, target)
	}
	// Replace only our own table in one netlink transaction, including on rollback.
	text := "add table inet yzpanel_network\ndelete table inet yzpanel_network\n"
	if nat.Len()+filter.Len() == 0 {
		return text, summary.String() + "无启用的规则，将撤销本模块配置", nil
	}
	text += "table inet yzpanel_network {\n comment \"yzpanel network policy\"\n" + defs.String()
	if filter.Len() > 0 {
		text += " chain zones {\n  type filter hook prerouting priority -110; policy accept;\n  iifname \"lo\" return\n  fib daddr type != local return\n  ct state established,related return\n  tcp dport { " + strings.Join(labels, ", ") + " } return\n" + filter.String() + " }\n"
	}
	if nat.Len() > 0 {
		text += " chain ports {\n  type nat hook prerouting priority -105; policy accept;\n  iifname \"lo\" return\n  fib daddr type != local return\n" + nat.String() + " }\n"
	}
	if post.Len() > 0 {
		text += " chain outgoing {\n  type nat hook postrouting priority 99; policy accept;\n" + post.String() + " }\n"
	}
	return text + "}\n", summary.String() + nat.String(), nil
}

func networkLoad(ctx context.Context, run Command, text string, check bool) error {
	dir := "/run/panel-executor"
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		// Boot recovery can run before the executor runtime directory exists.
		dir = "/run"
	}
	f, e := os.CreateTemp(dir, "network-*.nft")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.WriteString(text)
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	if e != nil {
		return e
	}
	args := []string{"-f", f.Name()}
	if check {
		args = append([]string{"-c"}, args...)
	}
	if _, err := run(ctx, "/usr/sbin/nft", args...); err != nil {
		return errors.New("网络策略未通过 nftables 校验或加载")
	}
	return nil
}

func restoreNetwork(ctx context.Context, run Command, raw string) error {
	var old networkSnapshot
	if json.Unmarshal([]byte(raw), &old) != nil {
		return errors.New("恢复记录异常")
	}
	text, _, e := networkRender(old)
	if e != nil {
		return e
	}
	if e = networkLoad(ctx, run, text, false); e != nil {
		return e
	}
	return atomicWrite(networkPath, []byte(raw), 0600)
}

func recoverNetwork() error {
	old, e := networkRead()
	if e != nil || old.Policy.Revision == 0 {
		return e
	}
	text, _, e := networkRender(old)
	if e != nil {
		return e
	}
	return networkLoad(context.Background(), RunCommand, text, false)
}

func (s *Service) networkRoutes(m *http.ServeMux) {
	for _, op := range []string{"status", "preview", "apply", "confirm", "rollback"} {
		m.HandleFunc("POST /v1/security/network/"+op, func(w http.ResponseWriter, r *http.Request) {
			var in core.NetworkRequest
			if !readJSON(w, r, &in) {
				return
			}
			out, err := s.networkOperation(r.Context(), op, in)
			if err != nil {
				respond(w, 409, map[string]string{"error": err.Error()})
				return
			}
			respond(w, 200, out)
		})
	}
}

func (s *Service) networkOperation(ctx context.Context, op string, in core.NetworkRequest) (out core.NetworkState, err error) {
	lock, e := firewallLock()
	if e != nil {
		return out, e
	}
	defer lock.Close()
	old, e := networkRead()
	if e != nil {
		return out, e
	}
	out.Policy = old.Policy
	paths, e := filepath.Glob(filepath.Join(firewallGuardDir, "*.json"))
	if e != nil {
		return out, e
	}
	for _, path := range paths {
		g, e := readFirewallGuard(strings.TrimSuffix(filepath.Base(path), ".json"))
		if e != nil {
			return out, e
		}
		if g.State != "pending" {
			continue
		}
		out.Pending = true
		if g.Network && g.Actor == in.Actor {
			out.ChangeID, out.Deadline = g.ChangeID, g.Deadline
			if (op == "confirm" || op == "rollback") && in.ChangeID == g.ChangeID {
				if op == "confirm" {
					if time.Now().Unix() >= g.Deadline || in.Connection == g.Connection || in.Connection == "" {
						return out, errors.New("请在期限内从新连接确认")
					}
					raw, _ := json.Marshal(old)
					if string(raw) != g.New {
						return out, errors.New("网络策略在确认前发生变化")
					}
					g.State = "committed"
					e = saveFirewallGuard(g)
				} else {
					e = restoreFirewallGuard(ctx, s.Config.Run, g)
				}
				if e != nil {
					return out, e
				}
				_, _ = s.Config.Run(ctx, "/usr/bin/systemctl", "stop", "panel-firewall-rollback@"+g.ChangeID+".timer")
				return core.NetworkState{}, nil
			}
		}
	}
	if op == "status" {
		raw, readErr := s.Config.Run(ctx, "/usr/sbin/nft", "-t", "list", "table", "inet", "yzpanel_network")
		out.Loaded = readErr == nil && strings.Contains(raw, "yzpanel network policy")
		return out, nil
	}
	if out.Pending || op != "preview" && op != "apply" || in.Policy.Revision != old.Policy.Revision {
		return out, errors.New("策略已变化或有待确认操作，请刷新")
	}
	if current, err := s.Config.Run(ctx, "/usr/sbin/nft", "-t", "list", "table", "inet", "yzpanel_network"); err == nil && !strings.Contains(current, "yzpanel network policy") {
		return out, errors.New("同名网络策略表不属于面板，拒绝覆盖")
	}
	if e = s.sshPendingAdmission(); e != nil {
		return out, e
	}
	if e = in.Policy.Validate(); e != nil {
		return out, e
	}
	candidate := networkSnapshot{Policy: in.Policy, Protected: in.Protected}
	candidate.Policy.Revision++
	for _, f := range in.Policy.Forwards {
		if !f.Enabled || f.Target == "" {
			continue
		}
		flag, e := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
		if e != nil || strings.TrimSpace(string(flag)) != "1" {
			return out, errors.New("跨主机转发需要已开启 IPv4 转发")
		}
		target := netip.MustParseAddr(f.Target)
		if networkLocalAddress(target) {
			return out, errors.New("目标为本机地址，请使用本机转发")
		}
	}
	if len(in.Policy.Forwards)+len(in.Policy.Blocks) > 0 {
		if err := s.panelAccessPendingGuard(); err != nil {
			return out, err
		}
		actual, e := firewallSSHPorts(ctx, s.Config.Run, core.FirewallConfig{Enabled: true, DefaultAction: "drop"})
		if e != nil {
			return out, e
		}
		candidate.Protected = append(candidate.Protected, actual...)
	}
	text, summary, e := networkRender(candidate)
	if e != nil {
		return out, e
	}
	raw, _ := json.Marshal(candidate)
	if len(raw) > 24576 {
		return out, errors.New("策略过大")
	}
	if e = networkLoad(ctx, s.Config.Run, text, true); e != nil {
		return out, e
	}
	out.Digest = core.Hash(string(raw) + text)
	out.Preview = summary
	if op == "preview" {
		return out, nil
	}
	if in.Digest != out.Digest || !core.ValidID(in.ChangeID) || in.Actor == "" || in.Connection == "" {
		return out, errors.New("预览已变化，请重新校验")
	}
	prior, _ := json.Marshal(old)
	g := firewallGuard{ChangeID: in.ChangeID, Network: true, Old: string(prior), New: string(raw), State: "pending", Actor: in.Actor, Connection: in.Connection, Deadline: time.Now().Unix() + 45}
	if e = saveFirewallGuard(g); e != nil {
		return out, e
	}
	timer := "panel-firewall-rollback@" + g.ChangeID + ".timer"
	if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", "start", timer); e != nil {
		g.State = "rolled_back"
		_ = saveFirewallGuard(g)
		return out, e
	}
	if e = atomicWrite(networkPath, raw, 0600); e == nil {
		e = networkLoad(ctx, s.Config.Run, text, false)
	}
	if e != nil {
		if restoreFirewallGuard(context.Background(), s.Config.Run, g) != nil {
			return out, errors.New("网络策略恢复待核对")
		}
		return out, e
	}
	out.Pending, out.ChangeID, out.Deadline = true, g.ChangeID, g.Deadline
	return out, nil
}
