package core

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// Status remains the configured site intent. Runtime is a read-only observation;
// it must never disable a site or change a queued enable/disable operation.
type SiteRuntime struct {
	State     string `json:"state"`
	Detail    string `json:"detail"`
	CheckedAt string `json:"checked_at,omitempty"`
}

type SiteRuntimeView struct {
	Site
	Runtime SiteRuntime `json:"runtime"`
}

func siteServiceDependencies(site Site) []MonitorServiceRequest {
	settings := DefaultSiteSettings(site.Settings)
	deps := []MonitorServiceRequest{{Kind: "nginx", ResourceID: "nginx", Label: "Nginx"}}
	if settings.WebServer == "apache" {
		deps = append(deps, MonitorServiceRequest{Kind: "apache", ResourceID: "apache", Label: "Apache"})
	}
	if site.PHPVersionID != "" && settings.Mode == "files" {
		id := site.RuntimeInstanceID
		if id == "" {
			id = PHPInstanceID(site)
		}
		deps = append(deps, MonitorServiceRequest{Kind: "php", ResourceID: id, Label: "PHP-FPM"})
	}
	return deps
}

func (a *Server) siteRuntimeViews(ctx context.Context, sites []Site) []SiteRuntimeView {
	out := make([]SiteRuntimeView, 0, len(sites))
	requests := []MonitorServiceRequest{}
	seen := map[string]bool{}
	for _, site := range sites {
		v := SiteRuntimeView{Site: site, Runtime: SiteRuntime{State: "unknown", Detail: "网站服务状态未确认"}}
		switch site.Status {
		case "stopped":
			v.Runtime = SiteRuntime{State: "paused", Detail: "站点已停用"}
		case "provisioning":
			v.Runtime = SiteRuntime{State: "provisioning", Detail: "站点正在配置"}
		case "needs_attention":
			v.Runtime = SiteRuntime{State: "needs_attention", Detail: "站点配置需要处理"}
		case "running":
			for _, dep := range siteServiceDependencies(site) {
				key := serviceMetric(dep.Kind, dep.ResourceID)
				if !seen[key] {
					requests = append(requests, dep)
					seen[key] = true
				}
			}
		}
		out = append(out, v)
	}
	if len(requests) == 0 || a.Executor == nil {
		return out
	}
	// Live probes share one bounded deadline. A failed/missing response never
	// falls back to the database intent or an older successful observation.
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	actual := map[string]MonitorServiceActual{}
	for start := 0; start < len(requests); start += 500 {
		end := min(start+500, len(requests))
		batch := requests[start:end]
		var response struct {
			Services []MonitorServiceActual `json:"services"`
		}
		if err := a.Executor.Call(probeCtx, "POST", "/v1/monitor/services", map[string]any{"services": batch}, &response); err != nil {
			continue
		}
		allowed, observed := map[string]bool{}, map[string]MonitorServiceActual{}
		for _, dep := range batch {
			allowed[serviceMetric(dep.Kind, dep.ResourceID)] = true
		}
		valid := true
		for _, item := range response.Services {
			key := serviceMetric(item.Kind, item.ResourceID)
			if !allowed[key] || observed[key].Kind != "" {
				valid = false
				break
			}
			observed[key] = item
		}
		if valid {
			for key, item := range observed {
				actual[key] = item
			}
		}
	}
	checkedAt := Now()
	for i := range out {
		if out[i].Status != "running" {
			continue
		}
		details := []string{}
		state, unknown := "running", false
		for _, dep := range siteServiceDependencies(out[i].Site) {
			item, ok := actual[serviceMetric(dep.Kind, dep.ResourceID)]
			switch {
			case ok && item.LoadState == "loaded" && item.ActualState == "active" && item.SubState == "running":
			case ok && item.LoadState == "loaded" && (item.ActualState == "inactive" || item.ActualState == "failed"):
				state = "service_stopped"
				details = append(details, dep.Label+" 未运行")
			default:
				unknown = true
				details = append(details, dep.Label+" 状态未确认")
			}
		}
		// A confirmed stopped dependency is sufficient to rule out running even
		// when another dependency is unknown.
		if state == "running" && unknown {
			state = "unknown"
		}
		if state == "running" {
			details = append(details, "网站服务正在运行，访问结果需另行检查")
		}
		out[i].Runtime = SiteRuntime{State: state, Detail: strings.Join(details, "；"), CheckedAt: checkedAt}
	}
	return out
}

func siteRuntimeCounts(sites []SiteRuntimeView) map[string]int {
	counts := map[string]int{"sites": len(sites), "running_sites": 0, "enabled_sites": 0, "site_runtime_unknown": 0}
	for _, site := range sites {
		if site.Status == "running" {
			counts["enabled_sites"]++
		}
		if site.Runtime.State == "running" {
			counts["running_sites"]++
		} else if site.Runtime.State == "unknown" {
			counts["site_runtime_unknown"]++
		}
	}
	return counts
}

func (a *Server) sites(w http.ResponseWriter, r *http.Request, u identity) {
	sites, err := a.Store.Sites()
	if err != nil {
		fail(w, 500, "读取站点失败")
		return
	}
	send(w, 200, a.siteRuntimeViews(r.Context(), a.scopeSites(u, sites)))
}
