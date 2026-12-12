package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAnalyticsDeviceBreakdownUsesOnlyBoundedBrowserData(t *testing.T) {
	server, site, cfg := analyticsFixture(t, true)
	submit := func(kind, ua, band string) {
		event := AnalyticsEvent{ID: ID(), PageID: ID(), Visitor: ID(), Session: ID(), Kind: kind, Path: "/device-test",
			OperatingSystem: "injected-system-description", ScreenBand: band}
		data, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/collect/analytics/event?site="+cfg.SiteID+"&key="+cfg.Key, strings.NewReader(string(data)))
		req.Header.Set("Origin", "https://"+site.Domain)
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		server.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	submit("pageview", "Mozilla/5.0 (Windows NT 10.0) Chrome/122.0", "42")
	submit("pageview", "Mozilla/5.0 (Linux; Android 13) Mobile MicroMessenger/8.0", "20")
	submit("pageview", "unrecognized-agent", "1687x943")
	submit("engagement", "Mozilla/5.0 (Windows NT 10.0) Chrome/122.0", "42")

	report, err := server.Store.analyticsReport(t.Context(), site.ID, "", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for key, wanted := range map[string][]string{
		"operating_systems": {"Windows", "Android", "Unknown"},
		"screen_sizes":      {"1440–1919 × 768–1023", "768–1023 × 1–479", "Unknown"},
	} {
		rows := report[key].([]analyticsDimension)
		if len(rows) != len(wanted) {
			t.Fatal(key, rows)
		}
		counts := map[string]int{}
		for _, row := range rows {
			counts[row.Name] = row.Count
		}
		for _, label := range wanted {
			if counts[label] != 1 {
				t.Fatal(key, label, rows)
			}
		}
	}
	visits := report["sessions"].([]*analyticsSession)
	var android bool
	for _, visit := range visits {
		if visit.OperatingSystem == "Android" && visit.Browser == "WeChat" && visit.ScreenSize == "768–1023 × 1–479" {
			android = true
		}
	}
	if !android {
		t.Fatal("device fields missing from visit details")
	}
	var contaminated, attributed int
	err = server.Store.DB.QueryRow(`SELECT
		count(*) FILTER (WHERE data LIKE '%1687x943%' OR data LIKE '%injected-system-description%' OR data LIKE '%Windows NT%'),
		count(*) FILTER (WHERE kind!='pageview' AND (json_type(data,'$.screen_band') IS NOT NULL OR json_type(data,'$.operating_system') IS NOT NULL))
		FROM analytics_events`).Scan(&contaminated, &attributed)
	if err != nil || contaminated != 0 || attributed != 0 {
		t.Fatal(contaminated, attributed, err)
	}
}
