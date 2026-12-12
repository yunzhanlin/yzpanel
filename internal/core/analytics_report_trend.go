package core

import (
	"context"
	"sort"
	"strings"
	"time"
)

type analyticsTrendPoint struct {
	At          string `json:"at"`
	PV          int    `json:"pv"`
	UV          int    `json:"uv"`
	Addresses   int    `json:"addresses"`
	NewVisitors int    `json:"new_visitors"`
}

type analyticsTrendBucket struct {
	point    analyticsTrendPoint
	visitors map[string]struct{}
	address  map[string]struct{}
}

// First visits are relative to retained pageviews for this particular site.
// The surrounding report can still be partial if its selected window is large.
func (s *Store) analyticsFirstVisits(ctx context.Context, site string, from, to time.Time) (map[string]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT visitor, MIN(received) FROM analytics_events
		WHERE site_id = ? AND kind = 'pageview' AND received < ?
		GROUP BY visitor HAVING MIN(received) >= ?`, site, to.Unix(), from.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	first := make(map[string]int64)
	for rows.Next() {
		var visitor string
		var received int64
		if err := rows.Scan(&visitor, &received); err != nil {
			return nil, err
		}
		first[visitor] = received
	}
	return first, rows.Err()
}

func buildAnalyticsTrend(events []AnalyticsEvent, firstVisits map[string]int64, from, to time.Time) ([]analyticsTrendPoint, int, string) {
	granularity := "hour"
	unit := time.Hour
	if to.Sub(from) > 48*time.Hour {
		granularity, unit = "day", 24*time.Hour
	}
	buckets := make(map[string]*analyticsTrendBucket)
	seenFirst := make(map[string]struct{})
	for _, event := range events {
		if event.Kind != "pageview" {
			continue
		}
		key := time.Unix(event.Received, 0).UTC().Truncate(unit).Format(time.RFC3339)
		bucket := buckets[key]
		if bucket == nil {
			bucket = &analyticsTrendBucket{
				point: analyticsTrendPoint{At: key}, visitors: make(map[string]struct{}), address: make(map[string]struct{}),
			}
			buckets[key] = bucket
		}
		bucket.point.PV++
		bucket.visitors[event.Visitor] = struct{}{}
		if (event.ClientAddressSource == "direct" || event.ClientAddressSource == "managed_proxy") &&
			len(event.ClientAddressHash) == 64 && strings.Trim(event.ClientAddressHash, "0123456789abcdef") == "" {
			bucket.address[event.ClientAddressHash] = struct{}{}
		}
		if first, ok := firstVisits[event.Visitor]; ok && first == event.Received {
			if _, already := seenFirst[event.Visitor]; !already {
				seenFirst[event.Visitor] = struct{}{}
				bucket.point.NewVisitors++
			}
		}
	}
	points := make([]analyticsTrendPoint, 0, len(buckets))
	for _, bucket := range buckets {
		bucket.point.UV, bucket.point.Addresses = len(bucket.visitors), len(bucket.address)
		points = append(points, bucket.point)
	}
	sort.Slice(points, func(i, j int) bool { return points[i].At < points[j].At })
	return points, len(seenFirst), granularity
}
