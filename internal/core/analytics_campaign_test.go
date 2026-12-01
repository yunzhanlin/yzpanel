package core

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"local/panel/internal/appcatalog"
)

func TestAnalyticsCampaignAttributionUsesEntryWithinSiteAndWindow(t *testing.T) {
	a, _, config := analyticsFixture(t, true)
	if _, err := a.Store.CreateSiteAtDomain("Other", "analytics-campaign-other", "campaign-other.example", "", "admin"); err != nil {
		t.Fatal(err)
	}
	sites, err := a.Store.Sites()
	if err != nil || len(sites) != 2 {
		t.Fatal(sites, err)
	}
	other := sites[0].ID
	if other == config.SiteID {
		other = sites[1].ID
	}
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	from, until := now.Add(-10*time.Minute), now
	visitor := ID()
	record := func(site, session, page, campaign string, nav int64, received time.Time) {
		t.Helper()
		event := AnalyticsEvent{
			ID: ID(), Kind: "pageview", Visitor: visitor, Session: session, PageID: page, Path: "/campaign",
			Campaign: campaign, NavigationSeq: nav, Received: received.Unix(),
		}
		if err := a.Store.storeAnalyticsEvent(ctx, site, 30, event); err != nil {
			t.Fatal(err)
		}
	}
	seen := from.Add(time.Minute)
	spring, first := ID(), ID()
	record(config.SiteID, spring, ID(), "later-tag", 2, seen)
	record(config.SiteID, spring, first, "spring", 1, seen.Add(time.Second))
	record(config.SiteID, spring, first, "spring", 1, seen.Add(2*time.Second))
	record(config.SiteID, ID(), ID(), "spring", 1, seen)
	noTag := ID()
	record(config.SiteID, noTag, ID(), "", 1, seen)
	record(config.SiteID, noTag, ID(), "later-tag", 2, seen.Add(time.Second))
	past := ID()
	record(config.SiteID, past, ID(), "outside-window", 1, from.Add(-time.Second))
	record(config.SiteID, past, ID(), "continues", 2, seen)
	conflict, entry := ID(), ID()
	record(config.SiteID, conflict, entry, "conflict-left", 1, seen)
	record(config.SiteID, conflict, entry, "conflict-right", 1, seen)
	record(other, ID(), ID(), "other-site", 1, seen)
	record(config.SiteID, ID(), ID(), "excluded-end", 1, until)
	read := func() map[string]any {
		t.Helper()
		result, e := a.Store.analyticsReport(ctx, config.SiteID, from.Format(time.RFC3339), until.Format(time.RFC3339), now)
		if e != nil {
			t.Fatal(e)
		}
		return result
	}
	original := read()
	if _, exists := original["campaign_attribution"]; exists {
		t.Fatal("report without signed app exposed attribution")
	}
	for _, version := range []string{appcatalog.AnalyticsSessionActivityVersion, appcatalog.AnalyticsCampaignAttributionVersion} {
		_, err = a.Store.DB.Exec(`INSERT INTO app_registry_receipts(app_id,scope,target,version,sha256,updated_at)
			VALUES('website-analytics','website-analytics','website-analytics',?,?,?)
			ON CONFLICT(app_id,scope) DO UPDATE SET version=excluded.version`, version, strings.Repeat("b", 64), Now())
		if err != nil {
			t.Fatal(err)
		}
		result := read()
		if !reflect.DeepEqual(original["campaigns"], result["campaigns"]) || !reflect.DeepEqual(original["overview"], result["overview"]) {
			t.Fatal("existing browser totals changed")
		}
		attribution, exists := result["campaign_attribution"].(analyticsCampaignReport)
		want := analyticsCampaignReport{Rows: []analyticsCampaignRow{{Name: "spring", Sessions: 2, Visitors: 1, Pageviews: 3}},
			TaggedSessions: 2, UntaggedSessions: 1, UnattributedSessions: 2}
		if version == appcatalog.AnalyticsCampaignAttributionVersion {
			if !exists || !reflect.DeepEqual(attribution, want) {
				t.Fatalf("unexpected attribution: %+v", attribution)
			}
		} else if exists {
			t.Fatal("historical package borrowed the 2.4.7 report")
		}
	}
}

func TestAnalyticsCampaignAttributionKeepsCountsWhenActivityListIsBounded(t *testing.T) {
	var data analyticsCampaigns
	for i := analyticsCampaignRowLimit; i >= 0; i-- {
		event := AnalyticsEvent{Visitor: ID(), Campaign: fmt.Sprintf("campaign-%03d", i), NavigationSeq: 1}
		data.observe(analyticsPageOrdering{Events: []AnalyticsEvent{event}})
	}
	result := data.report(false)
	if !result.Partial || result.TaggedSessions != analyticsCampaignRowLimit+1 || len(result.Rows) != analyticsCampaignRowLimit ||
		result.Rows[0].Name != "campaign-000" || result.Rows[len(result.Rows)-1].Name != "campaign-099" {
		t.Fatal("campaign capacity or stable sort", result)
	}
	if !(&analyticsCampaigns{}).report(true).Partial {
		t.Fatal("source report partial marker was lost")
	}
}
