package core

import (
	"context"
	"sort"
	"strings"
)

type analyticsSourceSummary struct {
	Name                 string   `json:"name"`
	Channel              string   `json:"channel"`
	PV                   int      `json:"pv"`
	UV                   int      `json:"uv"`
	AvgEngagementSeconds *float64 `json:"avg_engagement_seconds,omitempty"`
}

type analyticsSourceTally struct {
	summary  analyticsSourceSummary
	visitors map[string]struct{}
	total    float64
	sessions int
}

func analyticsSourceChannel(host string, ownDomains map[string]bool) string {
	if host == "Direct" || host == "" {
		return "direct"
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ownDomains[host] {
		return "internal"
	}
	for _, engine := range []string{"google.com", "google.com.hk", "google.co.uk", "google.co.jp", "bing.com", "baidu.com", "duckduckgo.com", "search.yahoo.com", "so.com", "sogou.com", "yandex.ru"} {
		if host == engine || strings.HasSuffix(host, "."+engine) {
			return "search"
		}
	}
	return "external"
}

func (s *Store) analyticsSourceBreakdown(ctx context.Context, siteID string, events []AnalyticsEvent, sessions map[string]*analyticsSession) ([]analyticsSourceSummary, []analyticsDimension, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT domain FROM sites WHERE id=? UNION SELECT domain FROM site_domains WHERE site_id=? AND source_job=''`, siteID, siteID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	domains := make(map[string]bool)
	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			return nil, nil, err
		}
		domains[strings.TrimSuffix(strings.ToLower(domain), ".")] = true
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	tallies := make(map[string]*analyticsSourceTally)
	channels := make(map[string]int)
	for _, event := range events {
		if event.Kind != "pageview" {
			continue
		}
		host := event.Referer
		if host == "" {
			host = "Direct"
		}
		source := tallies[host]
		if source == nil {
			source = &analyticsSourceTally{
				summary:  analyticsSourceSummary{Name: host, Channel: analyticsSourceChannel(host, domains)},
				visitors: make(map[string]struct{}),
			}
			tallies[host] = source
		}
		source.summary.PV++
		source.visitors[event.Visitor] = struct{}{}
		channels[source.summary.Channel]++
	}
	for _, session := range sessions {
		if source := tallies[session.Source]; session.Pages > 0 && source != nil {
			source.total += session.Duration
			source.sessions++
		}
	}

	sources := make([]analyticsSourceSummary, 0, len(tallies))
	for _, source := range tallies {
		result := source.summary
		result.UV = len(source.visitors)
		if source.sessions > 0 {
			average := source.total / float64(source.sessions)
			result.AvgEngagementSeconds = &average
		}
		sources = append(sources, result)
	}
	sort.Slice(sources, func(i, j int) bool {
		if sources[i].PV == sources[j].PV {
			return sources[i].Name < sources[j].Name
		}
		return sources[i].PV > sources[j].PV
	})
	return sources[:min(100, len(sources))], analyticsDimensions(channels), nil
}
