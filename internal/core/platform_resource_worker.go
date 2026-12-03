package core

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"local/panel/internal/appcatalog"
)

type platformResourceMetrics struct {
	Load bool
	Swap bool
}

func platformResourceMetricsForVersion(version string) platformResourceMetrics {
	return platformResourceMetrics{
		Load: appcatalog.PlatformLoadAlertsSupported(version),
		Swap: appcatalog.PlatformSwapAlertsSupported(version),
	}
}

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

func (a *Server) platformResourcePage(ctx context.Context, installation string, query platformResourceHistoryQuery, metrics platformResourceMetrics) (platformResourcePage, error) {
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
	out.Rules, err = a.Store.platformResourceRules(ctx, installation, metrics)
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
	out.History, err = a.Store.platformResourceHistory(ctx, installation, query, metrics)
	if len(out.History) > platformResourceHistoryLimit {
		out.History = out.History[:platformResourceHistoryLimit]
		out.HistoryMore = true
	}
	return out, err
}

func parsePlatformResourceHistoryQuery(rawQuery string) (platformResourceHistoryQuery, error) {
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return platformResourceHistoryQuery{}, errors.New("告警历史查询参数无效")
	}
	for _, key := range []string{"history_offset", "history_host", "history_metric", "history_state"} {
		if len(values[key]) > 1 {
			return platformResourceHistoryQuery{}, errors.New("告警历史筛选条件重复")
		}
	}
	query := platformResourceHistoryQuery{
		host: values.Get("history_host"), metric: values.Get("history_metric"), state: values.Get("history_state"),
	}
	if raw := values.Get("history_offset"); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return query, errors.New("告警历史页码无效")
		}
		query.offset = int64(n)
	}
	if query.host != "" && !platformHostIDPattern.MatchString(query.host) {
		return query, errors.New("主机标识无效")
	}
	if _, maximum := platformResourceThresholdBounds(query.metric); query.metric != "" && maximum <= 0 {
		return query, errors.New("告警指标无效")
	}
	if query.state != "" && query.state != "active" && query.state != "resolved" && query.state != "retired" {
		return query, errors.New("告警状态无效")
	}
	return query, nil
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
			status, err := a.platformMaintenanceStatus(ctx)
			if err != nil {
				fail(w, 409, "请先核对运维平台的安装状态")
				return
			}
			installation := status.InstallationID
			metrics := platformResourceMetricsForVersion(status.Version)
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
				if platformLoadWindow(in.Metric) >= 0 && !metrics.Load {
					fail(w, 409, "请更新运维平台签名应用后配置负载告警")
					return
				}
				if in.Metric == "swap" && !metrics.Swap {
					fail(w, 409, "请更新运维平台签名应用后配置 Swap 告警")
					return
				}
				if err = a.Store.savePlatformResourceRule(ctx, u, installation, in.platformResourceRuleInput, r.Method == http.MethodDelete); err != nil {
					fail(w, 409, err.Error())
					return
				}
				send(w, 200, map[string]bool{"saved": true})
				return
			}
			query, err := parsePlatformResourceHistoryQuery(r.URL.RawQuery)
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			out, err := a.platformResourcePage(ctx, installation, query, metrics)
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
	stamp, _ := health["sampled_at"].(string)
	at, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return nil, 0
	}
	if window := platformLoadWindow(metric); window >= 0 {
		value, valid := platformHealthLoadAverage(health, window)
		if !valid {
			return nil, 0
		}
		return &value, at.Unix()
	}
	if metric == "swap" {
		total, totalOK := health["swap_total"].(float64)
		free, freeOK := health["swap_free"].(float64)
		if !totalOK || !freeOK || total <= 0 || free < 0 || free > total {
			return nil, 0
		}
		value := (total - free) * 100 / total
		return &value, at.Unix()
	}
	key, flag := metric+"_percent", metric+"_available"
	if metric == "disk" {
		flag = "disk_percent_available"
	}
	value, valid := health[key].(float64)
	if !valid || value < 0 || value > 100 || health[flag] != true {
		return nil, 0
	}
	return &value, at.Unix()
}

func (a *Server) pollPlatformResourceAlerts(ctx context.Context) error {
	var enabled bool
	if err := a.Store.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM platform_resource_rules WHERE enabled=1)`).Scan(&enabled); err != nil || !enabled {
		return err
	}
	status, err := a.platformMaintenanceStatus(ctx)
	if err != nil {
		return nil
	}
	installation := status.InstallationID
	rules, err := a.Store.platformResourceRules(ctx, installation, platformResourceMetricsForVersion(status.Version))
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
	verified, err := a.platformMaintenanceStatus(ctx)
	if err != nil || verified.InstallationID != installation || verified.Version != status.Version {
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
