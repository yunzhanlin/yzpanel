package core

import "net/http"

func (a *Server) fileMonitorHistoryDetailRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/app-modules/file-monitor/history/{event}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		id := r.PathValue("event")
		if !ValidID(id) || r.URL.RawQuery != "" {
			fail(w, 400, "文件监控历史标识无效")
			return
		}
		var out any
		if err := a.Executor.Call(r.Context(), "GET", "/v1/app-modules/file-monitor/history/"+id, nil, &out); err != nil {
			fail(w, 409, "文件监控历史明细无法核对，原记录保留")
			return
		}
		send(w, 200, out)
	}))
}
