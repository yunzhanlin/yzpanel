package core

import (
	"encoding/json"
	"net/http"
	"time"
)

type analyticsSiteInventoryRow struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Domain string `json:"domain"`
	Mode   string `json:"mode"`
	PV     int    `json:"pv_24h"`
	UV     int    `json:"uv_24h"`
	Latest int64  `json:"latest_pageview_at,omitempty"`
}

func (a *Server) analyticsSiteInventory(w http.ResponseWriter, r *http.Request, u identity) {
	access, err := a.Store.UserAccess(u.ID)
	if err != nil {
		fail(w, 403, "网站统计访问权限无法核对")
		return
	}
	now := time.Now().UTC()
	w.Header().Set("Cache-Control", "no-store")
	rows, err := a.Store.DB.QueryContext(r.Context(), `
		WITH recent AS (
			SELECT site_id, COUNT(*) AS pv, COUNT(DISTINCT visitor) AS uv, MAX(received) AS latest
			FROM analytics_events
			WHERE kind='pageview' AND received>=? AND received<=?
			GROUP BY site_id
		)
		SELECT s.id, s.name, s.domain, s.settings_json, COALESCE(c.enabled,0),
			COALESCE(recent.pv,0), COALESCE(recent.uv,0), COALESCE(recent.latest,0)
		FROM sites s LEFT JOIN analytics_config c ON c.site_id=s.id
		LEFT JOIN recent ON recent.site_id=s.id
		WHERE s.status!='archived' AND NOT EXISTS (SELECT 1 FROM site_archives a WHERE a.site_id=s.id)
		ORDER BY s.created_at DESC, s.id`, now.Add(-24*time.Hour).Unix(), now.Unix())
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
		if err := rows.Scan(&row.ID, &row.Name, &row.Domain, &raw, &enabled, &row.PV, &row.UV, &row.Latest); err != nil {
			fail(w, 500, "读取网站采集状态失败")
			return
		}
		if len(access.SiteIDs) != 0 && !containsMenu(access.SiteIDs, row.ID) {
			continue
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
