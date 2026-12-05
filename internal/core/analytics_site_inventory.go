package core

import (
	"encoding/json"
	"net/http"
)

type analyticsSiteInventoryRow struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Domain string `json:"domain"`
	Mode   string `json:"mode"`
}

func (a *Server) analyticsSiteInventory(w http.ResponseWriter, r *http.Request, _ identity) {
	rows, err := a.Store.DB.QueryContext(r.Context(), `
		SELECT s.id, s.name, s.domain, s.settings_json, COALESCE(c.enabled,0)
		FROM sites s LEFT JOIN analytics_config c ON c.site_id=s.id
		WHERE s.status!='archived' AND NOT EXISTS (SELECT 1 FROM site_archives a WHERE a.site_id=s.id)
		ORDER BY s.created_at DESC, s.id`)
	if err != nil {
		fail(w, 500, "读取网站采集状态失败")
		return
	}
	defer rows.Close()
	out := make([]analyticsSiteInventoryRow, 0)
	for rows.Next() {
		var row analyticsSiteInventoryRow
		var raw string
		var enabled bool
		if err := rows.Scan(&row.ID, &row.Name, &row.Domain, &raw, &enabled); err != nil {
			fail(w, 500, "读取网站采集状态失败")
			return
		}
		var settings SiteSettings
		switch {
		case json.Unmarshal([]byte(raw), &settings) != nil:
			row.Mode = "unknown"
		case enabled != (settings.AnalyticsEndpoint != ""):
			row.Mode = "inconsistent"
		case !enabled:
			row.Mode = "off"
		case settings.AnalyticsInjectHTML:
			row.Mode = "automatic"
		default:
			row.Mode = "manual"
		}
		out = append(out, row)
	}
	if rows.Err() != nil {
		fail(w, 500, "读取网站采集状态失败")
		return
	}
	send(w, 200, map[string]any{"sites": out})
}
