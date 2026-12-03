package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"local/panel/internal/appcatalog"
)

const analyticsSavedFunnelLimit = 50

type analyticsSavedFunnel struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Steps         []string `json:"steps"`
	WindowSeconds int      `json:"window_seconds"`
	Revision      int64    `json:"revision"`
}

type analyticsSavedFunnelRequest struct {
	Name          string   `json:"name"`
	Steps         []string `json:"steps"`
	WindowSeconds int      `json:"window_seconds"`
	Revision      *int64   `json:"revision"`
}

type analyticsSavedFunnelResult struct {
	SiteID     string                `json:"site_id"`
	Definition analyticsSavedFunnel  `json:"definition"`
	Report     analyticsFunnelReport `json:"report"`
}

func (s *Store) migrateAnalyticsSavedFunnels() error {
	_, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS analytics_saved_funnels (
		site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
		id TEXT NOT NULL,
		name TEXT NOT NULL,
		steps_json TEXT NOT NULL CHECK(json_valid(steps_json)),
		window_seconds INTEGER NOT NULL CHECK(window_seconds BETWEEN 1 AND 86400),
		revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
		PRIMARY KEY(site_id,id),
		UNIQUE(site_id,name)
	)`)
	return err
}

func scanAnalyticsSavedFunnel(row interface{ Scan(...any) error }) (analyticsSavedFunnel, error) {
	var out analyticsSavedFunnel
	var raw string
	if err := row.Scan(&out.ID, &out.Name, &raw, &out.WindowSeconds, &out.Revision); err != nil {
		return out, err
	}
	err := json.Unmarshal([]byte(raw), &out.Steps)
	return out, err
}

const analyticsSavedFunnelColumns = "id,name,steps_json,window_seconds,revision"

func readAnalyticsSavedFunnel(ctx context.Context, db analyticsReceiptReader, site, id string) (analyticsSavedFunnel, error) {
	return scanAnalyticsSavedFunnel(db.QueryRowContext(ctx, "SELECT "+analyticsSavedFunnelColumns+
		" FROM analytics_saved_funnels WHERE site_id=? AND id=?", site, id))
}

func (a *Server) analyticsSavedFunnelRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/analytics/sites/{id}/funnels", a.authorize(a.listAnalyticsSavedFunnels))
	m.HandleFunc("PUT /api/analytics/sites/{id}/funnels/{funnel}", a.authorize(a.writeAnalyticsSavedFunnel))
	m.HandleFunc("DELETE /api/analytics/sites/{id}/funnels/{funnel}", a.authorize(a.deleteAnalyticsSavedFunnel))
	m.HandleFunc("GET /api/analytics/sites/{id}/funnels/{funnel}/report", a.authorize(a.reportAnalyticsSavedFunnel))
}

func (a *Server) savedFunnelScope(w http.ResponseWriter, r *http.Request) (site, funnel string, ok bool) {
	w.Header().Set("Cache-Control", "private, no-store")
	site, funnel = r.PathValue("id"), r.PathValue("funnel")
	if !ValidID(site) || funnel != "" && !ValidID(funnel) {
		fail(w, 400, "网站或漏斗标识无效")
		return site, funnel, false
	}
	if !a.Store.analyticsHasReceipt(r.Context(), appcatalog.AnalyticsSavedFunnelsVersion, appcatalog.AnalyticsDashboardVersion) {
		fail(w, 409, "请先从应用商店更新网站分析")
		return site, funnel, false
	}
	if _, err := a.Store.Site(site); err != nil {
		fail(w, 404, "网站不存在")
		return site, funnel, false
	}
	return site, funnel, true
}

func (a *Server) listAnalyticsSavedFunnels(w http.ResponseWriter, r *http.Request, _ identity) {
	site, _, ok := a.savedFunnelScope(w, r)
	if !ok {
		return
	}
	rows, err := a.Store.DB.QueryContext(r.Context(), "SELECT "+analyticsSavedFunnelColumns+
		" FROM analytics_saved_funnels WHERE site_id=? ORDER BY name,id LIMIT ?", site, analyticsSavedFunnelLimit)
	if err != nil {
		fail(w, 503, "暂时无法读取漏斗")
		return
	}
	defer rows.Close()
	out := []analyticsSavedFunnel{}
	for rows.Next() {
		item, err := scanAnalyticsSavedFunnel(rows)
		if err != nil {
			fail(w, 503, "无法核对已保存的漏斗")
			return
		}
		out = append(out, item)
	}
	if rows.Err() != nil {
		fail(w, 503, "暂时无法读取漏斗")
		return
	}
	send(w, 200, out)
}

func (a *Server) writeAnalyticsSavedFunnel(w http.ResponseWriter, r *http.Request, u identity) {
	site, id, ok := a.savedFunnelScope(w, r)
	if !ok {
		return
	}
	var in analyticsSavedFunnelRequest
	if !decode(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	steps, err := analyticsFunnelPaths(in.Steps)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if in.Revision == nil || *in.Revision < 0 || *in.Revision >= 9007199254740991 ||
		in.Name == "" || len(in.Name) > 128 || strings.IndexFunc(in.Name, unicode.IsControl) >= 0 ||
		in.WindowSeconds < 1 || in.WindowSeconds > 86400 {
		fail(w, 400, "请填写漏斗名称、当前修订和 1–86400 秒的转化时限")
		return
	}
	ctx := r.Context()
	tx, err := a.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		fail(w, 503, "暂时无法保存漏斗")
		return
	}
	defer tx.Rollback()
	if !analyticsReceiptVerified(ctx, tx, appcatalog.AnalyticsSavedFunnelsVersion, appcatalog.AnalyticsDashboardVersion) {
		fail(w, 409, "网站分析版本已变更，请重新读取")
		return
	}
	current, err := readAnalyticsSavedFunnel(ctx, tx, site, id)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		fail(w, 503, "暂时无法核对漏斗")
		return
	}
	if exists && current.Revision == 1 && *in.Revision == 0 && current.Name == in.Name &&
		current.WindowSeconds == in.WindowSeconds && slices.Equal(current.Steps, steps) {
		send(w, 200, current)
		return
	}
	if exists && *in.Revision != current.Revision || !exists && *in.Revision != 0 {
		fail(w, 409, "漏斗已变更，请重新读取")
		return
	}
	var count int
	var duplicate bool
	err = tx.QueryRowContext(ctx, `SELECT count(*), EXISTS(
		SELECT 1 FROM analytics_saved_funnels WHERE site_id=? AND name=? AND id<>?
	) FROM analytics_saved_funnels WHERE site_id=?`, site, in.Name, id, site).Scan(&count, &duplicate)
	if err != nil {
		fail(w, 503, "暂时无法核对漏斗数量和名称")
		return
	}
	if duplicate || !exists && count >= analyticsSavedFunnelLimit {
		fail(w, 409, "漏斗名称已存在，或网站已达到 50 个漏斗的上限")
		return
	}
	out := analyticsSavedFunnel{ID: id, Name: in.Name, WindowSeconds: in.WindowSeconds, Steps: steps, Revision: *in.Revision + 1}
	encoded, err := json.Marshal(steps)
	if err != nil {
		fail(w, 400, "漏斗路径无效")
		return
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO analytics_saved_funnels(site_id,id,name,steps_json,window_seconds,revision) VALUES(?,?,?,?,?,?)
		ON CONFLICT(site_id,id) DO UPDATE SET name=excluded.name,steps_json=excluded.steps_json,
		window_seconds=excluded.window_seconds,revision=excluded.revision`, site, id, out.Name, string(encoded), out.WindowSeconds, out.Revision)
	if err == nil {
		_, err = tx.ExecContext(ctx, "INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'analytics.funnel.save',?,'succeeded',?)", u.Username, site+"/"+id, Now())
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		fail(w, 503, "暂时无法保存漏斗")
		return
	}
	if !exists {
		send(w, 201, out)
		return
	}
	send(w, 200, out)
}

func (a *Server) deleteAnalyticsSavedFunnel(w http.ResponseWriter, r *http.Request, u identity) {
	site, id, ok := a.savedFunnelScope(w, r)
	if !ok {
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query) != 1 || len(query["revision"]) != 1 {
		fail(w, 400, "请提供已读取的漏斗修订")
		return
	}
	revision, err := strconv.ParseInt(query.Get("revision"), 10, 64)
	if err != nil || revision < 1 {
		fail(w, 400, "漏斗修订无效")
		return
	}
	ctx := r.Context()
	tx, err := a.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		fail(w, 503, "暂时无法删除漏斗")
		return
	}
	defer tx.Rollback()
	if !analyticsReceiptVerified(ctx, tx, appcatalog.AnalyticsSavedFunnelsVersion, appcatalog.AnalyticsDashboardVersion) {
		fail(w, 409, "网站分析版本已变更")
		return
	}
	current, err := readAnalyticsSavedFunnel(ctx, tx, site, id)
	if errors.Is(err, sql.ErrNoRows) {
		send(w, 200, map[string]any{"id": id, "deleted": true})
		return
	}
	if err != nil {
		fail(w, 503, "暂时无法核对漏斗")
		return
	}
	if current.Revision != revision {
		fail(w, 409, "漏斗已修改，请重新读取后删除")
		return
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM analytics_saved_funnels WHERE site_id=? AND id=?", site, id)
	if err == nil {
		_, err = tx.ExecContext(ctx, "INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'analytics.funnel.delete',?,'succeeded',?)", u.Username, site+"/"+id, Now())
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		fail(w, 503, "暂时无法删除漏斗")
		return
	}
	send(w, 200, map[string]any{"id": id, "deleted": true})
}

func (a *Server) reportAnalyticsSavedFunnel(w http.ResponseWriter, r *http.Request, _ identity) {
	site, id, ok := a.savedFunnelScope(w, r)
	if !ok {
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		fail(w, 400, "漏斗查询参数无效")
		return
	}
	for key, values := range query {
		if key != "from" && key != "to" || len(values) != 1 {
			fail(w, 400, "漏斗报表仅接受唯一的时间边界")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	definition, err := readAnalyticsSavedFunnel(ctx, a.Store.DB, site, id)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "漏斗不存在")
		return
	}
	if err != nil {
		fail(w, 503, "暂时无法读取漏斗定义")
		return
	}
	now := time.Now()
	if _, _, err := analyticsWindow(query.Get("from"), query.Get("to"), now); err != nil {
		fail(w, 400, err.Error())
		return
	}
	report, err := a.Store.computeAnalyticsFunnel(ctx, site, definition.Steps, query.Get("from"), query.Get("to"), definition.WindowSeconds, now)
	if err != nil {
		fail(w, 503, "暂时无法生成漏斗报表")
		return
	}
	send(w, 200, analyticsSavedFunnelResult{SiteID: site, Definition: definition, Report: report})
}
