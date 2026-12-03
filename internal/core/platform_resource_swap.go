package core

import (
	"strconv"
	"strings"
)

// Linux exposes both counters in KiB. Reject missing, repeated or inconsistent
// counters rather than accepting an unavailable sample as zero utilization.
func parsePlatformSwapCounters(meminfo string) (total, free uint64, valid bool) {
	var haveTotal, haveFree bool
	for _, line := range strings.Split(meminfo, "\n") {
		name, value, found := strings.Cut(line, ":")
		if !found || (name != "SwapTotal" && name != "SwapFree") {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) != 2 || fields[1] != "kB" {
			return 0, 0, false
		}
		kib, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || kib > (1<<53-1)/1024 {
			return 0, 0, false
		}
		switch name {
		case "SwapTotal":
			if haveTotal {
				return 0, 0, false
			}
			total, haveTotal = kib*1024, true
		case "SwapFree":
			if haveFree {
				return 0, 0, false
			}
			free, haveFree = kib*1024, true
		}
	}
	return total, free, haveTotal && haveFree && free <= total
}
