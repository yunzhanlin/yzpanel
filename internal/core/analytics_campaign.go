package core

import (
	"sort"
	"strings"
)

const analyticsCampaignRowLimit = 100

type analyticsCampaignRow struct {
	Name      string `json:"name"`
	Sessions  int    `json:"sessions"`
	Visitors  int    `json:"visitors"`
	Pageviews int    `json:"pageviews"`
}

type analyticsCampaignReport struct {
	Rows                 []analyticsCampaignRow `json:"rows"`
	TaggedSessions       int                    `json:"tagged_sessions"`
	UntaggedSessions     int                    `json:"untagged_sessions"`
	UnattributedSessions int                    `json:"unattributed_sessions"`
	Partial              bool                   `json:"partial"`
}

type analyticsCampaignBucket struct {
	sessions, pageviews int
	visitors            map[string]struct{}
}

type analyticsCampaigns struct {
	groups                         map[string]*analyticsCampaignBucket
	tagged, untagged, unattributed int
}

// Attribute only sessions whose initial browser navigation is present in the
// report window. Later tagged pages cannot replace the initial campaign.
func (c *analyticsCampaigns) observe(ordered analyticsPageOrdering) {
	if ordered.Uncertain || len(ordered.Events) == 0 || ordered.Events[0].NavigationSeq != 1 {
		c.unattributed++
		return
	}
	entry := ordered.Events[0]
	campaign := strings.TrimSpace(entry.Campaign)
	if len(campaign) > 128 || strings.ContainsAny(campaign, "\r\n\x00") {
		c.unattributed++
		return
	}
	var views int
	var previous int64
	for _, event := range ordered.Events {
		if event.NavigationSeq == 1 && strings.TrimSpace(event.Campaign) != campaign {
			c.unattributed++
			return
		}
		if event.NavigationSeq != previous {
			views++
			previous = event.NavigationSeq
		}
	}
	if campaign == "" {
		c.untagged++
		return
	}
	if c.groups == nil {
		c.groups = make(map[string]*analyticsCampaignBucket)
	}
	bucket := c.groups[campaign]
	if bucket == nil {
		bucket = &analyticsCampaignBucket{visitors: make(map[string]struct{})}
		c.groups[campaign] = bucket
	}
	bucket.sessions++
	bucket.pageviews += views
	bucket.visitors[entry.Visitor] = struct{}{}
	c.tagged++
}

func (c *analyticsCampaigns) report(partial bool) analyticsCampaignReport {
	rows := make([]analyticsCampaignRow, 0, len(c.groups))
	for name, bucket := range c.groups {
		rows = append(rows, analyticsCampaignRow{
			Name: name, Sessions: bucket.sessions, Visitors: len(bucket.visitors), Pageviews: bucket.pageviews,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Sessions != rows[j].Sessions {
			return rows[i].Sessions > rows[j].Sessions
		}
		return rows[i].Name < rows[j].Name
	})
	if len(rows) > analyticsCampaignRowLimit {
		rows = rows[:analyticsCampaignRowLimit]
		partial = true
	}
	return analyticsCampaignReport{
		Rows: rows, TaggedSessions: c.tagged, UntaggedSessions: c.untagged,
		UnattributedSessions: c.unattributed, Partial: partial,
	}
}
