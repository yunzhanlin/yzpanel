package core

import (
	"net/http"

	"local/panel/internal/wafgeo"
)

func (a *Server) wafLocationRoutes(m *http.ServeMux, admin func(identity, http.ResponseWriter) bool) {
	m.HandleFunc("GET /api/software/nginx-waf/regions", a.authorize(func(w http.ResponseWriter, r *http.Request, actor identity) {
		w.Header().Set("Cache-Control", "no-store")
		if !admin(actor, w) {
			return
		}
		if r.URL.RawQuery != "" {
			fail(w, 400, "国内省市目录不接收查询参数")
			return
		}
		rows, err := wafgeo.Catalogue()
		if err != nil {
			fail(w, 503, "签名面板中的地区目录暂不可读取")
			return
		}
		send(w, 200, map[string]any{"release": wafgeo.Release, "regions": rows})
	}))
}
