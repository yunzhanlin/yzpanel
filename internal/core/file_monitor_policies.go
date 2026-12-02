package core

import (
	"errors"
	"net/http"
	"net/url"
)

func ParseFileMonitorPolicyQuery(rawQuery string) (AppModuleInput, error) {
	query, err := url.ParseQuery(rawQuery)
	invalid := errors.New("监控策略查询参数无效")
	if err != nil {
		return AppModuleInput{}, invalid
	}
	for key := range query {
		switch key {
		case "limit", "offset", "site_id":
		default:
			return AppModuleInput{}, invalid
		}
	}
	input, err := ParseModuleHistoryQuery(query)
	if err != nil || query.Has("site_id") && input.SiteID == "" || query.Has("limit") && input.Limit == 0 {
		return input, invalid
	}
	if input.Limit == 0 {
		input.Limit = 50
	}
	return input, nil
}

func (a *Server) fileMonitorPolicyRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/app-modules/file-monitor/policies", a.authorize(func(w http.ResponseWriter, r *http.Request, _ identity) {
		if _, err := ParseFileMonitorPolicyQuery(r.URL.RawQuery); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		var out any
		if err := a.Executor.Call(r.Context(), "GET", "/v1/app-modules/file-monitor/policies?"+r.URL.Query().Encode(), nil, &out); err != nil {
			fail(w, http.StatusConflict, "监控策略清单无法核对，请刷新")
			return
		}
		send(w, http.StatusOK, out)
	}))
}
