package core

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"
)

type platformResourceHostView struct {
	ID  string `json:"id"`
	SHA string `json:"sha"`
}

type platformResourcePage struct {
	Installation string                     `json:"installation_id"`
	Hosts        []platformResourceHostView `json:"hosts"`
	Rules        []platformResourceRule     `json:"rules"`
	History      []platformResourceAlert    `json:"history"`
	HistoryMore  bool                       `json:"history_has_more"`
}

func (a *Server) platformResourcePage(ctx context.Context, installation string, offset int64) (platformResourcePage, error) {
	out := platformResourcePage{Installation: installation, Hosts: []platformResourceHostView{}}
	hosts, err := a.Store.platformHealthHosts(ctx)
	if err != nil {
		return out, err
	}
	identities := map[string]string{}
	for _, host := range hosts {
		sha := platformHostIdentity(host.id, host.url, host.token, host.created)
		identities[host.id] = sha
		out.Hosts = append(out.Hosts, platformResourceHostView{host.id, sha})
	}
	out.Rules, err = a.Store.platformResourceRules(ctx, installation)
	if err != nil {
		return out, err
	}
	now := time.Now().Unix()
	for i := range out.Rules {
		rule := &out.Rules[i]
		rule.Bound = identities[rule.Host] == rule.HostSHA
		if !rule.Bound || !rule.Enabled || rule.SampledAt > now+30 || now-rule.SampledAt > 90 {
			rule.Value = nil
		}
	}
	out.History, err = a.Store.platformResourceHistory(ctx, installation, offset)
	if len(out.History) > platformResourceHistoryLimit {
		out.History = out.History[:platformResourceHistoryLimit]
		out.HistoryMore = true
	}
	return out, err
}

func (a *Server) platformResourceRoutes(m *http.ServeMux) {
	const path = "/api/app-modules/platform-ops/resource-alerts"
	for _, method := range []string{"GET", "POST", "DELETE"} {
		m.HandleFunc(method+" "+path, a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
			ctx := r.Context()
			w.Header().Set("Cache-Control", "no-store")
			if err := platformMaintenanceAdmin(ctx, a.Store.DB, u.ID); err != nil {
				fail(w, 403, err.Error())
				return
			}
			installation, err := a.platformMaintenanceInstallation(ctx)
			if err != nil {
				fail(w, 409, "请先核对运维平台的安装状态")
				return
			}
			if r.Method != http.MethodGet {
				var in struct {
					Installation string `json:"installation_id"`
					platformResourceRuleInput
				}
				if !decode(w, r, &in) {
					return
				}
				if in.Installation != installation {
					fail(w, 409, "运维平台安装实例已变化，请刷新")
					return
				}
				if err = a.Store.savePlatformResourceRule(ctx, u, installation, in.platformResourceRuleInput, r.Method == http.MethodDelete); err != nil {
					fail(w, 409, err.Error())
					return
				}
				send(w, 200, map[string]bool{"saved": true})
				return
			}
			var offset int64
			if raw := r.URL.Query().Get("history_offset"); raw != "" {
				n, parseErr := strconv.ParseUint(raw, 10, 32)
				if parseErr != nil {
					fail(w, 400, "告警历史页码无效")
					return
				}
				offset = int64(n)
			}
			out, err := a.platformResourcePage(ctx, installation, offset)
			if err != nil {
				fail(w, 503, "无法读取指标告警规则或历史")
				return
			}
			send(w, 200, out)
		}))
	}
}

func platformResourceValue(row map[string]any, metric string) (*float64, int64) {
	report, ok := row["report"].(map[string]any)
	if row["healthy"] != true || !ok {
		return nil, 0
	}
	health, ok := report["health"].(map[string]any)
	if !ok {
		return nil, 0
	}
	key, flag := metric+"_percent", metric+"_available"
	if metric == "disk" {
		flag = "disk_percent_available"
	}
	v, valid := health[key].(float64)
	stamp, _ := health["sampled_at"].(string)
	at, err := time.Parse(time.RFC3339Nano, stamp)
	if !valid || v < 0 || v > 100 || health[flag] != true || err != nil {
		return nil, 0
	}
	return &v, at.Unix()
}

func (a *Server) pollPlatformResourceAlerts(ctx context.Context) error {
	var enabled bool
	if err := a.Store.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM platform_resource_rules WHERE enabled=1)`).Scan(&enabled); err != nil || !enabled {
		return err
	}
	installation, err := a.platformMaintenanceInstallation(ctx)
	if err != nil {
		return nil
	}
	rules, err := a.Store.platformResourceRules(ctx, installation)
	if err != nil {
		return err
	}
	registered, err := a.Store.platformHealthHosts(ctx)
	if err != nil {
		return err
	}
	needed := map[string]bool{}
	for _, rule := range rules {
		if rule.Enabled {
			needed[rule.Host+"\x00"+rule.HostSHA] = true
		}
	}
	hosts := []platformHealthHost{}
	for _, host := range registered {
		pin := platformHostIdentity(host.id, host.url, host.token, host.created)
		if needed[host.id+"\x00"+pin] {
			hosts = append(hosts, host)
		}
	}
	if len(hosts) == 0 {
		return nil
	}
	rows, err := a.readRegisteredPlatformHealth(ctx, hosts)
	if err != nil {
		return err
	}
	// A lifecycle job can replace the installation while the remote read runs.
	verified, err := a.platformMaintenanceInstallation(ctx)
	if err != nil || verified != installation {
		return nil
	}
	snapshot := map[string]map[string]any{}
	for i, row := range rows {
		snapshot[hosts[i].id] = row
	}
	now := time.Now().Unix()
	for _, rule := range rules {
		row := snapshot[rule.Host]
		if !rule.Enabled || row["expected_sha"] != rule.HostSHA {
			continue
		}
		value, at := platformResourceValue(row, rule.Metric)
		if err := a.Store.evaluatePlatformResource(ctx, installation, rule, now, at, value); err != nil {
			return err
		}
	}
	return nil
}

func (a *Server) StartPlatformResourceAlerts(ctx context.Context) {
	go func() {
		tick := time.NewTicker(platformResourceInterval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				bounded, cancel := context.WithTimeout(ctx, platformResourceInterval)
				if err := a.pollPlatformResourceAlerts(bounded); err != nil && ctx.Err() == nil {
					log.Print("platform resource alert evaluation unavailable")
				}
				cancel()
			}
		}
	}()
}
