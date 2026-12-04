package core

import (
	"context"
	"net/http"
	"time"
)

const WAFTrafficWindow = 20
const WAFTrafficSiteLimit = 256

type WAFTrafficSample struct {
	End     string `json:"end"`
	Seconds []int  `json:"seconds"`
	Sites   int    `json:"sites"`
	Read    int    `json:"read"`
	Partial bool   `json:"partial"`
}

func (a *Server) wafTrafficRoute(m *http.ServeMux, admin func(identity, http.ResponseWriter) bool) {
	m.HandleFunc("GET /api/software/nginx-waf/traffic", a.authorize(func(w http.ResponseWriter, r *http.Request, actor identity) {
		w.Header().Set("Cache-Control", "no-store")
		if !admin(actor, w) {
			return
		}
		if r.URL.RawQuery != "" {
			fail(w, 400, "实时请求采样不接收查询参数")
			return
		}
		sites, err := a.Store.Sites()
		if err != nil {
			fail(w, 503, "受管站点目录暂不可核对")
			return
		}
		ids := make([]string, 0, min(len(sites), WAFTrafficSiteLimit))
		total := 0
		for _, site := range sites {
			if site.Settings.WebServer != "apache" && site.Status == "running" {
				total++
				if len(ids) < WAFTrafficSiteLimit {
					ids = append(ids, site.ID)
				}
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		var sample WAFTrafficSample
		if err := a.Executor.Call(ctx, http.MethodPost, "/v1/sites/waf-traffic", map[string]any{"site_ids": ids}, &sample); err != nil {
			fail(w, 503, "Nginx 已完成请求采样暂不可读取")
			return
		}
		sample.Sites = total
		sample.Partial = sample.Partial || len(ids) != total
		send(w, 200, sample)
	}))
}
