package core

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"local/panel/internal/wafgeo"
)

func TestWAFOperationsRetainsActiveBanIdentity(t *testing.T) {
	now := time.Date(2026, 12, 4, 2, 0, 0, 0, time.UTC)
	ban := WAFTimedBan{ID: strings.Repeat("a", 32), SiteID: strings.Repeat("b", 32), IP: "192.0.2.1",
		ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
	applied := &WAFOperations{Bans: []WAFTimedBan{ban}}
	if err := ValidateWAFTimedBanTransition(nil, applied, now); err != nil {
		t.Fatal(err)
	}
	if err := ValidateWAFTimedBanTransition(applied, nil, now); err == nil {
		t.Fatal("active record disappeared without revocation")
	}
	ban.Revoked = true
	revoked := &WAFOperations{Bans: []WAFTimedBan{ban}}
	if err := ValidateWAFTimedBanTransition(applied, revoked, now); err != nil {
		t.Fatal(err)
	}
	if err := ValidateWAFTimedBanTransition(revoked, applied, now); err == nil {
		t.Fatal("a revoked identity can be replayed")
	}
	if err := ValidateWAFTimedBanTransition(applied, nil, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func TestWAFOperationsGeographyUsesActualFilteredBlockEvents(t *testing.T) {
	now := time.Date(2026, 12, 4, 2, 0, 0, 0, time.UTC)
	timestamp := now.Add(-time.Minute).Format(time.RFC3339)
	site := strings.Repeat("a", 32)
	snapshot := WAFEventsPage{Events: []WAFEvent{
		{Time: timestamp, IP: "1.1.1.1", SiteID: site, Action: "block"},
		{Time: timestamp, IP: "192.0.2.1", SiteID: site, Action: "block"},
		{Time: timestamp, IP: "1.1.1.1", SiteID: site, Action: "observe"},
		{Time: timestamp, IP: "1.1.1.1", SiteID: strings.Repeat("b", 32), Action: "block"},
	}}
	query := url.Values{"geography": {"1"}, "action": {"block"}, "site_id": {site}, "limit": {"1"}}
	report, err := BuildWAFReport(snapshot, query, now)
	if err != nil || report.LocationRelease != wafgeo.Release || report.Blocked != 2 ||
		report.Observed != 0 || report.LocationUnknown != 1 || len(report.Locations) != 1 ||
		report.Locations[0].Count != 1 || len(report.Events) != 1 {
		t.Fatalf("unexpected bounded location report: %+v, %v", report, err)
	}
	query.Set("action", "observe")
	if _, err := BuildWAFReport(snapshot, query, now); err == nil {
		t.Fatal("a geography report accepted observed requests")
	}
}
