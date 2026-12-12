package executor

import (
	"fmt"
	"strconv"
	"strings"

	"local/panel/internal/core"
	"local/panel/internal/wafgeo"
)

const wafRegionalPrefixLimit = 256_000

// Each administrative rule owns its exact set of prefixes and optional site
// identity. It does not change the country data prepared by the original WAF.
func renderWAFRegional(out *strings.Builder, operations *core.WAFOperations, blockReason, observeReason string) (string, string, error) {
	if operations == nil {
		return blockReason, observeReason, nil
	}
	remaining := wafRegionalPrefixLimit
	var line [64]byte
	for i, rule := range operations.Regions {
		if !rule.Enabled {
			continue
		}
		prefixes, err := wafgeo.Prefixes(rule.Areas, remaining)
		if err != nil {
			return "", "", err
		}
		remaining -= len(prefixes)
		name := "pw_region_" + strconv.Itoa(i)
		fmt.Fprintf(out, "geo $remote_addr $%s {\n  default 0;\n", name)
		for _, prefix := range prefixes {
			text := prefix.AppendTo(append(line[:0], "  "...))
			out.Write(append(text, " 1;\n"...))
		}
		out.WriteString("}\n")
		source, match := "$"+name, "1"
		if rule.SiteID != "" {
			source, match = "$panel_waf_site:$"+name, rule.SiteID+":1"
		}
		previous := blockReason
		if rule.Action == "observe" {
			previous = observeReason
		}
		wafMap(out, source, name+"_reason", previous, []wafMapEntry{{match, wafQuote("subnational")}})
		if rule.Action == "observe" {
			observeReason = "$" + name + "_reason"
		} else {
			blockReason = "$" + name + "_reason"
		}
	}
	return blockReason, observeReason, nil
}
