package core

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"

	"local/panel/internal/appcatalog"
)

type analyticsUTM struct {
	Source  string `json:"source,omitempty"`
	Medium  string `json:"medium,omitempty"`
	Content string `json:"content,omitempty"`
	Term    string `json:"term,omitempty"`
}

func analyticsUTMLabel(raw string) bool {
	return len(raw) <= 128 && strings.IndexFunc(raw, unicode.IsControl) == -1
}

func (u *analyticsUTM) normalize() bool {
	for _, value := range []*string{&u.Source, &u.Medium, &u.Content, &u.Term} {
		*value = strings.TrimSpace(*value)
		if !analyticsUTMLabel(*value) {
			return false
		}
	}
	return true
}

type analyticsAdvertisingFilter struct {
	SourceKind string `json:"source_kind"`
	Source     string `json:"source"`
	Landing    string `json:"landing"`
}

type analyticsAdvertisingDimension struct {
	Rows    []analyticsCampaignRow `json:"rows"`
	Total   int                    `json:"total"`
	Partial bool                   `json:"partial"`
}

type analyticsAdvertisingReport struct {
	SiteID       string                                   `json:"site_id"`
	From         time.Time                                `json:"from"`
	To           time.Time                                `json:"to"`
	Filter       analyticsAdvertisingFilter               `json:"filter"`
	Dimensions   map[string]analyticsAdvertisingDimension `json:"dimensions"`
	Sessions     int                                      `json:"sessions"`
	Visitors     int                                      `json:"visitors"`
	Pageviews    int                                      `json:"pageviews"`
	Legacy       int                                      `json:"legacy_sessions"`
	Unattributed int                                      `json:"unattributed_sessions"`
	Partial      bool                                     `json:"partial"`
}

func analyticsAdvertisingQuery(site Site, values url.Values) (analyticsAdvertisingFilter, error) {
	var filter analyticsAdvertisingFilter
	for key, value := range values {
		switch key {
		case "from", "to", "source_kind", "source", "landing":
		default:
			return filter, errors.New("未知广告查询参数")
		}
		if len(value) != 1 {
			return filter, errors.New("广告查询参数不能重复")
		}
	}
	filter.SourceKind = values.Get("source_kind")
	filter.Source = strings.TrimSpace(values.Get("source"))
	switch filter.SourceKind {
	case "", "referrer":
		filter.SourceKind = "referrer"
		if filter.Source != "" {
			host, err := normalizeAnalyticsExclusionHost(filter.Source)
			if err != nil || strings.HasPrefix(host, "*.") {
				return filter, errors.New("来源域名须填写完整主机名")
			}
			filter.Source = host
		}
	case "utm":
		if !analyticsUTMLabel(filter.Source) {
			return filter, errors.New("UTM 来源格式无效")
		}
	default:
		return filter, errors.New("未知来源类型")
	}
	value := strings.TrimSpace(values.Get("landing"))
	if value == "" {
		return filter, nil
	}
	parsed, err := url.Parse(value)
	if err != nil || len(value) > 2048 || parsed.User != nil || parsed.Opaque != "" {
		return filter, errors.New("落地页地址无效")
	}
	if parsed.IsAbs() || parsed.Host != "" {
		if !analyticsOrigin(site, parsed.Scheme+"://"+parsed.Host) {
			return filter, errors.New("落地页 URL 须属于当前网站")
		}
	}
	page := parsed.EscapedPath()
	if page == "" && parsed.Host != "" {
		page = "/"
	}
	if parsed.Host == "" && !strings.HasPrefix(value, "/") {
		return filter, errors.New("请输入网站内绝对路径或完整 URL")
	}
	filter.Landing, err = analyticsPath(page)
	return filter, err
}

func analyticsAdvertisingEntry(pages []AnalyticsEvent) (AnalyticsEvent, int, bool) {
	order := analyticsOrderedPageviews(pages)
	if order.Uncertain || len(order.Events) == 0 || order.Events[0].NavigationSeq != 1 {
		return AnalyticsEvent{}, 0, false
	}
	first := order.Events[0]
	var navigation int64
	views := 0
	for _, event := range order.Events {
		if event.NavigationSeq == 1 && (event.Campaign != first.Campaign || event.Referer != first.Referer ||
			(event.UTM == nil) != (first.UTM == nil) || event.UTM != nil && first.UTM != nil && *event.UTM != *first.UTM) {
			return AnalyticsEvent{}, 0, false
		}
		if event.NavigationSeq != navigation {
			views++
			navigation = event.NavigationSeq
		}
	}
	return first, views, true
}

func (s *Store) analyticsAdvertising(ctx context.Context, id string, from, to time.Time, filter analyticsAdvertisingFilter) (analyticsAdvertisingReport, error) {
	out := analyticsAdvertisingReport{SiteID: id, From: from, To: to, Filter: filter, Dimensions: map[string]analyticsAdvertisingDimension{}}
	events, partial, err := s.loadAnalyticsReportEvents(ctx, id, from, to)
	if err != nil {
		return out, err
	}
	out.Partial = partial
	bySession := map[string][]AnalyticsEvent{}
	for _, event := range events {
		if event.Kind == "pageview" {
			bySession[event.Session] = append(bySession[event.Session], event)
		}
	}
	groups := map[string]map[string]*analyticsCampaignBucket{}
	for _, key := range []string{"campaign", "source", "medium", "content", "term", "referrer", "landing"} {
		groups[key] = map[string]*analyticsCampaignBucket{}
	}
	visitors := map[string]struct{}{}
	for _, pages := range bySession {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		entry, views, ok := analyticsAdvertisingEntry(pages)
		if !ok {
			out.Unattributed++
			continue
		}
		fields := analyticsUTM{}
		if entry.UTM != nil {
			fields = *entry.UTM
		}
		referrer := strings.TrimSuffix(entry.Referer, ".")
		source := referrer
		if filter.SourceKind == "utm" {
			source = fields.Source
		}
		if filter.Source != "" && source != filter.Source || filter.Landing != "" && entry.Path != filter.Landing {
			continue
		}
		out.Sessions++
		out.Pageviews += views
		visitors[entry.Visitor] = struct{}{}
		if entry.UTM == nil {
			out.Legacy++
		}
		values := map[string]string{"campaign": strings.TrimSpace(entry.Campaign), "source": fields.Source, "medium": fields.Medium,
			"content": fields.Content, "term": fields.Term, "referrer": referrer, "landing": entry.Path}
		for key, value := range values {
			if value == "" {
				continue
			}
			if groups[key][value] == nil {
				groups[key][value] = &analyticsCampaignBucket{visitors: map[string]struct{}{}}
			}
			bucket := groups[key][value]
			bucket.sessions++
			bucket.pageviews += views
			bucket.visitors[entry.Visitor] = struct{}{}
		}
	}
	out.Visitors = len(visitors)
	for key, bucket := range groups {
		rows := make([]analyticsCampaignRow, 0, len(bucket))
		for name, metrics := range bucket {
			rows = append(rows, analyticsCampaignRow{Name: name, Sessions: metrics.sessions, Visitors: len(metrics.visitors), Pageviews: metrics.pageviews})
		}
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].Pageviews != rows[j].Pageviews {
				return rows[i].Pageviews > rows[j].Pageviews
			}
			return rows[i].Name < rows[j].Name
		})
		total := len(rows)
		if total > analyticsCampaignRowLimit {
			rows = rows[:analyticsCampaignRowLimit]
		}
		out.Dimensions[key] = analyticsAdvertisingDimension{Rows: rows, Total: total, Partial: partial || total > len(rows)}
	}
	return out, nil
}

func (a *Server) analyticsAdvertisingReport(w http.ResponseWriter, r *http.Request, _ identity) {
	w.Header().Set("Cache-Control", "private, no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if !a.Store.analyticsHasReceipt(ctx, appcatalog.AnalyticsAdvertisingVersion, appcatalog.AnalyticsSavedFunnelsVersion, appcatalog.AnalyticsDashboardVersion) {
		fail(w, 409, "请先通过应用商店更新网站分析")
		return
	}
	site, err := a.Store.Site(r.PathValue("id"))
	if err != nil {
		fail(w, 404, "网站不存在")
		return
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		fail(w, 400, "广告查询参数无效")
		return
	}
	filter, err := analyticsAdvertisingQuery(site, values)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	from, to, err := analyticsWindow(values.Get("from"), values.Get("to"), time.Now())
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	out, err := a.Store.analyticsAdvertising(ctx, site.ID, from, to, filter)
	if err != nil {
		fail(w, 503, "暂时无法生成广告报表")
		return
	}
	send(w, 200, out)
}
