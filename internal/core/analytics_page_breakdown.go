package core

import "sort"

type analyticsPageSummary struct {
	Path                      string   `json:"path"`
	Title                     string   `json:"title,omitempty"`
	Pageviews                 int      `json:"pv"`
	Visitors                  int      `json:"uv"`
	Entries                   int      `json:"entries"`
	Exits                     int      `json:"exits"`
	AvgEngagementSeconds      *float64 `json:"avg_engagement_seconds,omitempty"`
	EntryBounceRate           *float64 `json:"entry_bounce_rate,omitempty"`
	EngagementNavigationCount int      `json:"engagement_navigation_count"`
}

type analyticsPageAggregation struct {
	data     analyticsPageSummary
	visitors map[string]struct{}
	total    float64
	bounces  int
}

func analyticsPageBreakdown(events []AnalyticsEvent, sessions map[string]*analyticsSession) []analyticsPageSummary {
	type navigation struct {
		visitor, session, page string
	}
	pages := make(map[string]*analyticsPageAggregation)
	navigations := make(map[navigation]*analyticsPageAggregation)
	for _, event := range events {
		if event.Kind != "pageview" {
			continue
		}
		page := pages[event.Path]
		if page == nil {
			page = &analyticsPageAggregation{data: analyticsPageSummary{Path: event.Path, Title: event.Title}, visitors: make(map[string]struct{})}
			pages[event.Path] = page
		}
		page.data.Pageviews++
		page.visitors[event.Visitor] = struct{}{}
		if event.PageID != "" {
			key := navigation{event.Visitor, event.Session, event.PageID}
			previous, found := navigations[key]
			if !found {
				navigations[key] = page
			} else if previous != page {
				navigations[key] = nil
			}
		}
	}
	measured := make(map[navigation]bool)
	for _, event := range events {
		if event.Kind != "engagement" {
			continue
		}
		key := navigation{event.Visitor, event.Session, event.PageID}
		page := navigations[key]
		if page == nil || event.Path != page.data.Path {
			continue
		}
		page.total += event.Duration
		if !measured[key] {
			page.data.EngagementNavigationCount++
			measured[key] = true
		}
	}
	for _, session := range sessions {
		if page := pages[session.Entry]; page != nil {
			page.data.Entries++
			if session.Pages == 1 && session.Duration < 10 {
				page.bounces++
			}
		}
		if page := pages[session.Exit]; page != nil {
			page.data.Exits++
		}
	}
	items := make([]analyticsPageSummary, 0, len(pages))
	for _, page := range pages {
		page.data.Visitors = len(page.visitors)
		if page.data.EngagementNavigationCount > 0 {
			value := page.total / float64(page.data.EngagementNavigationCount)
			page.data.AvgEngagementSeconds = &value
		}
		if page.data.Entries > 0 {
			value := 100 * float64(page.bounces) / float64(page.data.Entries)
			page.data.EntryBounceRate = &value
		}
		items = append(items, page.data)
	}
	const limit = 100
	selected := make(map[string]analyticsPageSummary)
	for _, score := range []func(analyticsPageSummary) int{
		func(page analyticsPageSummary) int { return page.Pageviews },
		func(page analyticsPageSummary) int { return page.Entries },
		func(page analyticsPageSummary) int { return page.Exits },
	} {
		sort.Slice(items, func(i, j int) bool {
			if score(items[i]) == score(items[j]) {
				return items[i].Path < items[j].Path
			}
			return score(items[i]) > score(items[j])
		})
		for _, item := range items[:min(limit, len(items))] {
			if score(item) == 0 {
				break
			}
			selected[item.Path] = item
		}
	}
	result := make([]analyticsPageSummary, 0, len(selected))
	for _, page := range selected {
		result = append(result, page)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Pageviews == result[j].Pageviews {
			return result[i].Path < result[j].Path
		}
		return result[i].Pageviews > result[j].Pageviews
	})
	return result
}
