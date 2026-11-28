package executor

import (
	"errors"
	"strconv"
	"strings"
)

type cpuAccounting struct {
	Total, Idle, User, System uint64
}

// Linux /proc/stat counts guest time within user/nice already. Sum only the
// first eight counters; adding guest/guest_nice again inflates the denominator.
// User includes nice; System includes irq and softirq. Steal remains in total
// busy time, so the two displayed components need not add up to total busy.
func parseCPUAccounting(data string) (cpuAccounting, error) {
	fields := strings.Fields(strings.SplitN(data, "\n", 2)[0])
	if len(fields) < 9 || fields[0] != "cpu" {
		return cpuAccounting{}, errors.New("invalid aggregate CPU counters")
	}
	var values [8]uint64
	var out cpuAccounting
	for i := range values {
		v, err := strconv.ParseUint(fields[i+1], 10, 64)
		if err != nil || v > ^uint64(0)-out.Total {
			return cpuAccounting{}, errors.New("invalid or overflowing CPU counter")
		}
		values[i] = v
		out.Total += v
	}
	out.User = values[0] + values[1]
	out.System = values[2] + values[5] + values[6]
	out.Idle = values[3] + values[4]
	return out, nil
}
