package core

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"local/panel/internal/appcatalog"
)

const analyticsDashboardMaxRevision = 9007199254740991

type analyticsDashboardProfile struct {
	SiteID         string `json:"site_id"`
	Title          string `json:"title"`
	WindowHours    int    `json:"window_hours"`
	RefreshSeconds int    `json:"refresh_seconds"`
	Revision       int64  `json:"revision"`
}

type analyticsDashboardBucket struct {
	From  time.Time `json:"from"`
	Views int       `json:"views"`
}

type analyticsDashboardReport struct {
	Profile  analyticsDashboardProfile  `json:"profile"`
	From     time.Time                  `json:"from"`
	To       time.Time                  `json:"to"`
	Views    int                        `json:"views"`
	Visitors int                        `json:"visitors"`
	Sessions int                        `json:"sessions"`
	Active   int                        `json:"active_visitors"`
	Partial  bool                       `json:"partial"`
	Trend    []analyticsDashboardBucket `json:"trend"`
	Pages    []analyticsDimension       `json:"pages"`
	Sources  []analyticsDimension       `json:"sources"`
}

func (s *Store) migrateAnalyticsDashboard() error {
	_, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS analytics_dashboards (
		site_id TEXT PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
		title TEXT NOT NULL,
		window_hours INTEGER NOT NULL CHECK(window_hours IN (1,24,168)),
		refresh_seconds INTEGER NOT NULL CHECK(refresh_seconds IN (60,120,300)),
		revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991)
	)`)
	return err
}

func readAnalyticsDashboard(ctx context.Context, db analyticsReceiptReader, site string) (analyticsDashboardProfile, error) {
	profile := analyticsDashboardProfile{SiteID: site, WindowHours: 24, RefreshSeconds: 120}
	err := db.QueryRowContext(ctx, `SELECT title,window_hours,refresh_seconds,revision
		FROM analytics_dashboards WHERE site_id=?`, site).Scan(&profile.Title, &profile.WindowHours, &profile.RefreshSeconds, &profile.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return profile, err
}

func (a *Server) analyticsDashboardRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/analytics/sites/{id}/dashboard", a.authorize(a.getAnalyticsDashboard))
	m.HandleFunc("PUT /api/analytics/sites/{id}/dashboard", a.authorize(a.saveAnalyticsDashboard))
	m.HandleFunc("GET /api/analytics/sites/{id}/dashboard/report", a.authorize(a.getAnalyticsDashboardReport))
}

func (a *Server) analyticsDashboardScope(w http.ResponseWriter, r *http.Request) (string, bool) {
	w.Header().Set("Cache-Control", "private, no-store")
	site := r.PathValue("id")
	if !ValidID(site) {
		fail(w, 400, "网站标识无效")
		return "", false
	}
	if !a.Store.analyticsHasReceipt(r.Context(), appcatalog.AnalyticsDashboardVersion) {
		fail(w, 409, "请先从应用商店更新网站分析")
		return "", false
	}
	if _, err := a.Store.Site(site); err != nil {
		fail(w, 404, "网站不存在")
		return "", false
	}
	return site, true
}

func (a *Server) getAnalyticsDashboard(w http.ResponseWriter, r *http.Request, _ identity) {
	site, ok := a.analyticsDashboardScope(w, r)
	if !ok {
		return
	}
	profile, err := readAnalyticsDashboard(r.Context(), a.Store.DB, site)
	if err != nil {
		fail(w, 503, "暂时无法读取大屏配置")
		return
	}
	send(w, 200, profile)
}

func (a *Server) saveAnalyticsDashboard(w http.ResponseWriter, r *http.Request, u identity) {
	site, ok := a.analyticsDashboardScope(w, r)
	if !ok {
		return
	}
	var in struct {
		Title          string `json:"title"`
		WindowHours    int    `json:"window_hours"`
		RefreshSeconds int    `json:"refresh_seconds"`
		Revision       *int64 `json:"revision"`
	}
	if !decode(w, r, &in) {
		return
	}
	in.Title = strings.TrimSpace(in.Title)
	if utf8.RuneCountInString(in.Title) > 80 || strings.IndexFunc(in.Title, unicode.IsControl) >= 0 ||
		in.WindowHours != 1 && in.WindowHours != 24 && in.WindowHours != 168 ||
		in.RefreshSeconds != 60 && in.RefreshSeconds != 120 && in.RefreshSeconds != 300 ||
		in.Revision == nil || *in.Revision < 0 || *in.Revision >= analyticsDashboardMaxRevision {
		fail(w, 400, "请输入有效的大屏标题、时间范围、刷新间隔和配置修订")
		return
	}
	ctx := r.Context()
	tx, err := a.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		fail(w, 503, "暂时无法保存大屏配置")
		return
	}
	defer tx.Rollback()
	if !analyticsReceiptVerified(ctx, tx, appcatalog.AnalyticsDashboardVersion) {
		fail(w, 409, "网站分析版本已变更，请重新读取")
		return
	}
	current, err := readAnalyticsDashboard(ctx, tx, site)
	if err != nil {
		fail(w, 503, "暂时无法核对大屏配置")
		return
	}
	out := analyticsDashboardProfile{site, in.Title, in.WindowHours, in.RefreshSeconds, *in.Revision + 1}
	if current == out {
		send(w, 200, current)
		return
	}
	if *in.Revision != current.Revision {
		fail(w, 409, "大屏配置已由其他会话修改，请重新读取")
		return
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO analytics_dashboards(site_id,title,window_hours,refresh_seconds,revision)
		VALUES(?,?,?,?,?) ON CONFLICT(site_id) DO UPDATE SET title=excluded.title,window_hours=excluded.window_hours,
		refresh_seconds=excluded.refresh_seconds,revision=excluded.revision`, site, out.Title, out.WindowHours, out.RefreshSeconds, out.Revision)
	if err == nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO audit_logs(actor,action,target,result,created_at)
			VALUES(?,'analytics.dashboard.save',?,'succeeded',?)`, u.Username, site, Now())
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		fail(w, 503, "暂时无法保存大屏配置")
		return
	}
	send(w, 200, out)
}

func (a *Server) getAnalyticsDashboardReport(w http.ResponseWriter, r *http.Request, _ identity) {
	site, ok := a.analyticsDashboardScope(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	profile, err := readAnalyticsDashboard(ctx, a.Store.DB, site)
	if err == nil {
		var report analyticsDashboardReport
		report, err = a.Store.analyticsDashboardReport(ctx, profile, time.Now())
		if err == nil {
			send(w, 200, report)
			return
		}
	}
	fail(w, 503, "暂时无法读取大屏统计")
}

func (s *Store) analyticsDashboardReport(ctx context.Context, profile analyticsDashboardProfile, now time.Time) (analyticsDashboardReport, error) {
	to := now.UTC().Truncate(time.Second)
	from := to.Add(-time.Duration(profile.WindowHours) * time.Hour)
	events, partial, err := s.loadAnalyticsReportEvents(ctx, profile.SiteID, from, to)
	if err != nil {
		return analyticsDashboardReport{}, err
	}
	out := analyticsDashboardReport{Profile: profile, From: from, To: to, Partial: partial}
	step := time.Hour
	switch profile.WindowHours {
	case 1:
		step = 5 * time.Minute
	case 168:
		step = 24 * time.Hour
	}
	out.Trend = make([]analyticsDashboardBucket, int(to.Sub(from)/step))
	for index := range out.Trend {
		out.Trend[index].From = from.Add(time.Duration(index) * step)
	}
	pages, sources := map[string]int{}, map[string]int{}
	visitors, sessions, active := map[string]bool{}, map[string]bool{}, map[string]bool{}
	activeSince := to.Add(-5 * time.Minute).Unix()
	for _, event := range events {
		if !analyticsPassivePerformance(event.Kind) && event.Received >= activeSince {
			active[event.Visitor] = true
		}
		if event.Kind != "pageview" {
			continue
		}
		out.Views++
		visitors[event.Visitor], sessions[event.Session] = true, true
		pages[event.Path]++
		source := event.Referer
		if source == "" {
			source = "Direct"
		}
		sources[source]++
		bucket := int((event.Received - from.Unix()) / int64(step/time.Second))
		if bucket >= 0 && bucket < len(out.Trend) {
			out.Trend[bucket].Views++
		}
	}
	out.Visitors, out.Sessions, out.Active = len(visitors), len(sessions), len(active)
	out.Pages = analyticsDimensions(pages)
	out.Sources = analyticsDimensions(sources)
	out.Pages = out.Pages[:min(6, len(out.Pages))]
	out.Sources = out.Sources[:min(6, len(out.Sources))]
	return out, nil
}
