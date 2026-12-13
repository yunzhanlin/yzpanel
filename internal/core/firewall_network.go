package core

import (
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"local/panel/internal/wafgeo"
)

type PortMapping struct {
	Protocol    string `json:"protocol"`
	Port        int    `json:"port"`
	Source      string `json:"source"`
	Target      string `json:"target"`
	Destination int    `json:"destination"`
	Enabled     bool   `json:"enabled"`
}
type RegionBlock struct {
	Places   []string `json:"places"`
	Protocol string   `json:"protocol"`
	Ports    string   `json:"ports"`
	Enabled  bool     `json:"enabled"`
}
type NetworkPolicy struct {
	Forwards []PortMapping `json:"forwards"`
	Blocks   []RegionBlock `json:"blocks"`
	Revision int64         `json:"revision"`
}
type NetworkRequest struct {
	Policy     NetworkPolicy `json:"policy"`
	Digest     string        `json:"digest"`
	ChangeID   string        `json:"change_id"`
	Actor      string        `json:"actor"`
	Connection string        `json:"connection"`
	Protected  []int         `json:"protected"`
}
type NetworkState struct {
	Policy   NetworkPolicy `json:"policy"`
	Loaded   bool          `json:"loaded"`
	Pending  bool          `json:"pending"`
	ChangeID string        `json:"change_id,omitempty"`
	Deadline int64         `json:"deadline,omitempty"`
	Digest   string        `json:"digest,omitempty"`
	Preview  string        `json:"preview,omitempty"`
}

func validBlockPorts(s string) bool {
	if s == "*" {
		return true
	}
	if len(s) > 120 || strings.Count(s, ",") >= 16 {
		return false
	}
	last := 0
	for _, part := range strings.Split(s, ",") {
		a, b, span := strings.Cut(part, "-")
		lo, err := strconv.Atoi(a)
		if err != nil || strconv.Itoa(lo) != a || lo <= last || lo > 65535 {
			return false
		}
		last = lo
		if span {
			hi, err := strconv.Atoi(b)
			if err != nil || strconv.Itoa(hi) != b || hi <= lo || hi > 65535 {
				return false
			}
			last = hi
		}
	}
	return true
}

func (p NetworkPolicy) Validate() error {
	if p.Revision < 0 || len(p.Forwards) > 32 || len(p.Blocks) > 8 {
		return errors.New("最多配置 32 条端口转发、8 条地区封禁")
	}
	seen := map[string]bool{}
	for _, f := range p.Forwards {
		if f.Protocol != "tcp" && f.Protocol != "udp" || f.Port < 1 || f.Port > 65535 || f.Destination < 1 || f.Destination > 65535 {
			return errors.New("转发协议或端口无效")
		}
		prefix, err := netip.ParsePrefix(f.Source)
		if err != nil || !prefix.Addr().Is4() || prefix.Masked().String() != f.Source {
			return errors.New("来源请填写规范的 IPv4 网段")
		}
		if f.Target != "" {
			ip, e := netip.ParseAddr(f.Target)
			if e != nil || !ip.Is4() || !ip.IsPrivate() || prefix.Bits() == 0 {
				return errors.New("跨主机转发需指定内网 IPv4 目标及受限来源网段")
			}
		} else if f.Destination == f.Port {
			return errors.New("本机转发的入口和目标端口不能相同")
		}
		key := f.Protocol + strconv.Itoa(f.Port)
		if f.Enabled && seen[key] {
			return errors.New("同一协议的入口端口不能重复启用")
		}
		if f.Enabled {
			seen[key] = true
		}
	}
	for _, b := range p.Blocks {
		if len(b.Places) < 1 || len(b.Places) > 16 || b.Protocol != "tcp" && b.Protocol != "udp" && b.Protocol != "both" || !validBlockPorts(b.Ports) {
			return errors.New("请选 1–16 个地区，端口按升序填写且不得重叠")
		}
		for _, id := range b.Places {
			if len(id) == 0 || len(id) > 64 {
				return errors.New("地区标识无效")
			}
		}
	}
	return nil
}

func (a *Server) networkFirewallRoutes(m *http.ServeMux) {
	for _, op := range []string{"status", "places", "preview", "apply", "confirm", "rollback"} {
		method := "POST"
		if op == "status" || op == "places" {
			method = "GET"
		}
		m.HandleFunc(method+" /api/security/network/"+op, a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
			w.Header().Set("Cache-Control", "no-store")
			access, err := a.Store.UserAccess(u.ID)
			if err != nil || !fullAdministrator(access) || len(access.SiteIDs) > 0 {
				fail(w, 403, "仅完整主机管理员可管理网络策略")
				return
			}
			if op == "places" {
				regions, e := wafgeo.Catalogue()
				countries, ce := wafgeo.Countries()
				if e != nil || ce != nil {
					fail(w, 503, "地区库不可用")
					return
				}
				send(w, 200, map[string]any{"regions": regions, "countries": countries, "release": wafgeo.Release})
				return
			}
			var in NetworkRequest
			if method == "POST" && !decode(w, r, &in) {
				return
			}
			in.Actor = u.Username
			in.Connection = Hash(requestConnectionID(r))
			in.Protected = nil
			if op == "preview" || op == "apply" {
				if e := in.Policy.Validate(); e != nil {
					fail(w, 400, e.Error())
					return
				}
				panel, e := a.Store.PanelAccess()
				if e != nil {
					fail(w, 503, "面板入口无法核对")
					return
				}
				in.Protected = []int{panel.Port, panel.HTTPPort}
			}
			if op == "apply" {
				in.ChangeID = ID()
			}
			write := op == "apply" || op == "confirm" || op == "rollback"
			if write && a.Store.Audit(u.Username, "network."+op, in.ChangeID, "requested") != nil {
				fail(w, 503, "无法写入网络策略审计")
				return
			}
			var out NetworkState
			if a.Executor == nil {
				fail(w, 503, "执行器不可用")
				return
			}
			err = a.Executor.Call(r.Context(), "POST", "/v1/security/network/"+op, in, &out)
			if err != nil {
				fail(w, 409, err.Error())
				return
			}
			if write {
				_ = a.Store.Audit(u.Username, "network."+op, in.ChangeID, "success")
			}
			if op == "apply" {
				w.Header().Set("Connection", "close")
				r.Close = true
			}
			send(w, 200, out)
		}))
	}
}
