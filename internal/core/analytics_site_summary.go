package core

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

type analyticsSiteTraffic struct {
	SiteID string `json:"site_id"`
	PV     int    `json:"pv"`
	UV     int    `json:"uv"`
}

type analyticsFleetPoint struct {
	At time.Time `json:"at"`
	PV int       `json:"pv"`
	UV int       `json:"uv"`
}

type analyticsFleetSummary struct {
	From        time.Time              `json:"from"`
	To          time.Time              `json:"to"`
	Granularity string                 `json:"granularity"`
	PV          int                    `json:"pv"`
	UV          int                    `json:"uv"`
	Sites       []analyticsSiteTraffic `json:"sites"`
	Trend       []analyticsFleetPoint  `json:"trend"`
}

func (a *Server) analyticsSiteSummary(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "private, no-store")
	query := r.URL.Query()
	rawFrom, rawTo := query.Get("from"), query.Get("to")
	now := time.Now().UTC().Truncate(time.Second)
	from, to, err := analyticsWindow(rawFrom, rawTo, now)
	if err != nil || (rawFrom == "") != (rawTo == "") || from.Nanosecond() != 0 || to.Nanosecond() != 0 || to.After(now.Add(time.Second)) {
		fail(w, http.StatusBadRequest, "请选择精确到秒、最长 31 天的统计窗口")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	out, err := a.Store.readAnalyticsSiteSummary(ctx, u.ID, from, to)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "暂时无法汇总网站访问量")
		return
	}
	send(w, http.StatusOK, out)
}

func (s *Store) readAnalyticsSiteSummary(ctx context.Context, actor string, from, to time.Time) (analyticsFleetSummary, error) {
	out := analyticsFleetSummary{
		From: from, To: to, Granularity: "hour",
		Sites: []analyticsSiteTraffic{}, Trend: []analyticsFleetPoint{},
	}
	bucket := int64(3600)
	if to.Sub(from) > 48*time.Hour {
		bucket, out.Granularity = 86400, "day"
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	access, err := readUserAccessContext(ctx, tx, actor)
	if err != nil {
		return out, err
	}
	scope, err := json.Marshal(access.SiteIDs)
	if err != nil {
		return out, err
	}
	const eligible = `WITH eligible AS (
		SELECT s.id FROM sites s
		WHERE s.status!='archived' AND NOT EXISTS (SELECT 1 FROM site_archives a WHERE a.site_id=s.id)
		  AND (?1=0 OR s.id IN (SELECT value FROM json_each(?2)))
	)`
	rows, err := tx.QueryContext(ctx, eligible+`
		SELECT s.id, count(e.id), count(DISTINCT e.visitor)
		FROM eligible s
		LEFT JOIN analytics_events e ON e.site_id=s.id AND e.kind='pageview' AND e.received>=?3 AND e.received<?4
		GROUP BY s.id ORDER BY s.id`, len(access.SiteIDs), string(scope), from.Unix(), to.Unix())
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var row analyticsSiteTraffic
		if err := rows.Scan(&row.SiteID, &row.PV, &row.UV); err != nil {
			rows.Close()
			return out, err
		}
		out.Sites = append(out.Sites, row)
		out.PV += row.PV
		// Visitor keys belong to a site. Sum the distinct counts within
		// individual sites without attempting to correlate those visitors.
		out.UV += row.UV
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	rows.Close()

	rows, err = tx.QueryContext(ctx, eligible+`,
		site_bucket AS (
			SELECT (e.received / ?5) * ?5 moment, COUNT(*) pv, COUNT(DISTINCT e.visitor) uv
			FROM eligible s JOIN analytics_events e ON e.site_id=s.id
			WHERE e.kind='pageview' AND e.received>=?3 AND e.received<?4
			GROUP BY e.site_id,moment
		)
		SELECT moment,sum(pv),sum(uv) FROM site_bucket GROUP BY moment ORDER BY moment`,
		len(access.SiteIDs), string(scope), from.Unix(), to.Unix(), bucket)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var row analyticsFleetPoint
		var moment int64
		if err := rows.Scan(&moment, &row.PV, &row.UV); err != nil {
			return out, err
		}
		row.At = time.Unix(moment, 0).UTC()
		out.Trend = append(out.Trend, row)
	}
	return out, rows.Err()
}
