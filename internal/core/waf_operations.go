package core

import (
	"errors"
	"net/netip"
	"time"

	"local/panel/internal/wafgeo"
)

// WAFOperations is separate from the older signed policy format so its
// absence leaves historical manifests and transaction fingerprints identical.
type WAFOperations struct {
	Bans          []WAFTimedBan     `json:"temporary_bans,omitempty"`
	RegionRelease string            `json:"region_release,omitempty"`
	Regions       []WAFRegionalRule `json:"regions,omitempty"`
}

type WAFRegionalRule struct {
	ID      string   `json:"id"`
	SiteID  string   `json:"site_id,omitempty"`
	Areas   []string `json:"areas"`
	Action  string   `json:"action"`
	Enabled bool     `json:"enabled"`
}

type WAFTimedBan struct {
	ID        string `json:"id"`
	SiteID    string `json:"site_id"`
	IP        string `json:"ip"`
	ExpiresAt string `json:"expires_at"`
	Revoked   bool   `json:"revoked,omitempty"`
}

func validateWAFOperations(operations *WAFOperations) error {
	if operations == nil {
		return nil
	}
	if len(operations.Bans) > 256 {
		return errors.New("临时封禁最多保存 256 条记录")
	}
	if len(operations.Regions) > 16 || (len(operations.Regions) > 0 && operations.RegionRelease != wafgeo.Release) ||
		(operations.RegionRelease != "" && operations.RegionRelease != wafgeo.Release) {
		return errors.New("省市限制须使用当前签名数据，最多 16 条规则")
	}
	regional := make(map[string]bool, len(operations.Regions))
	for _, rule := range operations.Regions {
		if !ValidID(rule.ID) || regional[rule.ID] || (rule.SiteID != "" && !ValidID(rule.SiteID)) ||
			(rule.Action != "block" && rule.Action != "observe") || len(rule.Areas) < 1 || len(rule.Areas) > 16 {
			return errors.New("省市规则须包含唯一标识、有效站点、1–16 个地区和拦截或观察动作")
		}
		if err := wafgeo.ValidateSelection(rule.Areas); err != nil {
			return err
		}
		regional[rule.ID] = true
	}
	ids := make(map[string]bool, len(operations.Bans))
	for _, ban := range operations.Bans {
		ip, ipErr := netip.ParseAddr(ban.IP)
		expires, timeErr := time.Parse(time.RFC3339, ban.ExpiresAt)
		if !ValidID(ban.ID) || ids[ban.ID] || !ValidID(ban.SiteID) ||
			ipErr != nil || ip.Zone() != "" || ip.Unmap().String() != ban.IP ||
			timeErr != nil || expires.UTC().Format(time.RFC3339) != ban.ExpiresAt ||
			expires.Unix() < 1 || expires.Unix() > 9_999_999_999 {
			return errors.New("临时封禁必须包含唯一记录、受管网站、规范 IP 和 UTC 秒级到期时间")
		}
		ids[ban.ID] = true
	}
	return nil
}

// A retained row has a fixed address, scope and deadline. Revocation is
// one-way; a subsequent ban always has a new identity and explicit duration.
func ValidateWAFTimedBanTransition(before, after *WAFOperations, now time.Time) error {
	known := make(map[string]WAFTimedBan)
	if before != nil {
		for _, ban := range before.Bans {
			known[ban.ID] = ban
		}
	}
	if after != nil {
		for _, ban := range after.Bans {
			if original, exists := known[ban.ID]; exists {
				if original.IP != ban.IP || original.SiteID != ban.SiteID ||
					original.ExpiresAt != ban.ExpiresAt || (original.Revoked && !ban.Revoked) {
					return errors.New("原临时封禁不能覆盖或恢复，请新建独立任务")
				}
				delete(known, ban.ID)
				continue
			}
			expires, err := time.Parse(time.RFC3339, ban.ExpiresAt)
			if err != nil || ban.Revoked || !expires.After(now) || expires.After(now.Add(30*24*time.Hour)) {
				return errors.New("新临时封禁到期时间须在未来 30 天内")
			}
		}
	}
	for _, ban := range known {
		expires, err := time.Parse(time.RFC3339, ban.ExpiresAt)
		if err != nil || (!ban.Revoked && expires.After(now)) {
			return errors.New("仍生效的临时封禁须先解封，以保留原记录")
		}
	}
	return nil
}
