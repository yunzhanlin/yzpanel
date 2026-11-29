package core

import "net/http"

func (a *Server) fileMonitorKernelRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/app-modules/file-monitor/events", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		in, err := ParseModuleHistoryQuery(r.URL.Query())
		if err != nil || in.ResourceID != "" {
			fail(w, 400, "文件事件筛选参数无效")
			return
		}
		var out any
		if err = a.Executor.Call(r.Context(), "GET", "/v1/app-modules/file-monitor/events?"+r.URL.Query().Encode(), nil, &out); err != nil {
			fail(w, 409, "实时文件事件无法核对，原记录保留")
			return
		}
		send(w, 200, out)
	}))
}
