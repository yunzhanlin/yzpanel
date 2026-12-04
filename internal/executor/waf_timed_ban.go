package executor

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

// Nginx's $msec is a decimal Unix timestamp. Compile a fixed decimal
// comparison from each validated epoch so a block expires in the request
// worker itself, even if the panel, scheduler or database is stopped.
func wafBeforeEpoch(epoch int64) string {
	upper := strconv.FormatInt(epoch, 10)
	parts := make([]string, 0, len(upper)+1)
	if len(upper) > 1 {
		parts = append(parts, fmt.Sprintf("[0-9]{1,%d}", len(upper)-1))
	}
	for i, digit := range upper {
		if digit == '0' {
			continue
		}
		part := upper[:i] + fmt.Sprintf("[0-%c]", digit-1)
		if remaining := len(upper) - i - 1; remaining > 0 {
			part += fmt.Sprintf("[0-9]{%d}", remaining)
		}
		parts = append(parts, part)
	}
	return "~^" + upper + ":(?:" + strings.Join(parts, "|") + `)\.[0-9]{3}$`
}

func renderWAFTimedBans(out *strings.Builder, operations *core.WAFOperations) bool {
	if operations == nil || len(operations.Bans) == 0 {
		return false
	}
	bySite := make(map[string]map[netip.Addr]int64)
	distinct := map[int64]bool{}
	for _, record := range operations.Bans {
		if record.Revoked {
			continue
		}
		deadline, err := time.Parse(time.RFC3339, record.ExpiresAt)
		if err != nil {
			return false
		}
		address, err := netip.ParseAddr(record.IP)
		if err != nil {
			return false
		}
		expiries := bySite[record.SiteID]
		if expiries == nil {
			expiries = make(map[netip.Addr]int64)
			bySite[record.SiteID] = expiries
		}
		expiries[address] = max(expiries[address], deadline.Unix())
	}
	if len(bySite) == 0 {
		return false
	}
	sites := make([]string, 0, len(bySite))
	for site := range bySite {
		sites = append(sites, site)
	}
	sort.Strings(sites)
	entries := make([]wafMapEntry, 0, len(sites))
	for index, site := range sites {
		name := "pw_ban_site_" + strconv.Itoa(index)
		expiries := bySite[site]
		addresses := make([]netip.Addr, 0, len(expiries))
		for address := range expiries {
			addresses = append(addresses, address)
		}
		sort.Slice(addresses, func(i, j int) bool { return addresses[i].Compare(addresses[j]) < 0 })
		fmt.Fprintf(out, "geo $remote_addr $%s {\n  default 0;\n", name)
		for _, address := range addresses {
			epoch := expiries[address]
			distinct[epoch] = true
			fmt.Fprintf(out, "  %s %d;\n", netip.PrefixFrom(address, address.BitLen()), epoch)
		}
		out.WriteString("}\n")
		entries = append(entries, wafMapEntry{site, "$" + name})
	}
	wafMap(out, "$panel_waf_site", "pw_ban_deadline", "0", entries)
	epochs := make([]int64, 0, len(distinct))
	for epoch := range distinct {
		epochs = append(epochs, epoch)
	}
	sort.Slice(epochs, func(i, j int) bool { return epochs[i] < epochs[j] })
	conditions := make([]wafMapEntry, 0, len(epochs))
	for _, epoch := range epochs {
		conditions = append(conditions, wafMapEntry{wafBeforeEpoch(epoch), "1"})
	}
	wafMap(out, "$pw_ban_deadline:$msec", "pw_timed_ban", "0", conditions)
	return true
}
