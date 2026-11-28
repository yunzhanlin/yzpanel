package executor

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// No arbitrary stdin runner is exposed. Only the rule-only batch derived from
// the durable original intrusion plan is accepted; sets, addresses, timers and
// other firewall objects cannot be changed through this adapter.
var intrusionNftInputLine = regexp.MustCompile(`^replace rule inet ([A-Za-z][A-Za-z0-9_-]{0,63}) ([A-Za-z][A-Za-z0-9_-]{0,63}) handle ([1-9][0-9]*) tcp dport \{ ([0-9]+(?:, [0-9]+)*) \} (ip6?) saddr @([A-Za-z][A-Za-z0-9_-]{0,63}) (drop|reject with (?:icmp|icmpv6|icmpx) type port-unreachable)$`)

func validateIntrusionNftInput(input []byte, name string, args []string) error {
	if name != "/usr/sbin/nft" || !slices.Equal(args, []string{"-c", "-f", "-"}) && !slices.Equal(args, []string{"-f", "-"}) || len(input) == 0 || len(input) > 4096 || input[len(input)-1] != '\n' {
		return errors.New("intrusion nft command or input is outside the fixed contract")
	}
	lines := strings.Split(strings.TrimSuffix(string(input), "\n"), "\n")
	if len(lines) < 1 || len(lines) > 2 {
		return errors.New("intrusion nft batch exceeds the two-rule contract")
	}
	handles := map[uint64]bool{}
	families := map[string]bool{}
	var scope, ports string
	for _, line := range lines {
		m := intrusionNftInputLine.FindStringSubmatch(line)
		if m == nil {
			return errors.New("intrusion nft batch contains a non-rule operation")
		}
		handle, err := strconv.ParseUint(m[3], 10, 64)
		if err != nil || handle == 0 || handles[handle] || families[m[5]] {
			return errors.New("intrusion nft batch has ambiguous rule identity")
		}
		handles[handle], families[m[5]] = true, true
		labels := strings.Split(m[4], ", ")
		last := 0
		for _, label := range labels {
			port, err := strconv.Atoi(label)
			if err != nil || port < 1 || port > 65535 || port <= last || strconv.Itoa(port) != label || len(labels) > 16 {
				return errors.New("intrusion nft batch ports are not canonical")
			}
			last = port
		}
		if scope != "" && (scope != m[1]+"/"+m[2] || ports != m[4]) || m[5] == "ip" && strings.Contains(m[7], "icmpv6") || m[5] == "ip6" && strings.Contains(m[7], "with icmp type") {
			return errors.New("intrusion nft batch rule scopes differ")
		}
		scope, ports = m[1]+"/"+m[2], m[4]
	}
	return nil
}

func runIntrusionNftInput(ctx context.Context, input []byte, name string, args ...string) (string, error) {
	if err := validateIntrusionNftInput(input, name, args); err != nil {
		return "", err
	}
	bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return runCommandInput(bounded, input, name, args...)
}
