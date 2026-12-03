package core

import (
	"errors"
	"net/http"
)

func (a *Server) fileMonitorKernelRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/app-modules/file-monitor/events", a.authorize(func(w http.ResponseWriter, r *http.Request, _ identity) {
		query := r.URL.Query()
		_, snapshot, err := ParseFileMonitorEventQuery(query)
		if err != nil {
			fail(w, 400, "文件事件筛选参数无效")
			return
		}
		var out any
		if err = a.Executor.Call(r.Context(), "GET", "/v1/app-modules/file-monitor/events?"+query.Encode(), nil, &out); err != nil {
			var executorError *ExecutorHTTPError
			if snapshot.Bound && errors.As(err, &executorError) && executorError.Status == http.StatusConflict &&
				executorError.Code == FileMonitorEventSnapshotExpiredCode {
				fail(w, 409, ErrFileMonitorEventSnapshotExpired.Error())
				return
			}
			fail(w, 409, "实时文件事件无法核对，原记录保留")
			return
		}
		send(w, 200, out)
	}))
}
