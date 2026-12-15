package executor

import (
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type taskSocket struct {
	owner          int
	noCounters     bool
	sent, received uint64
}
type taskNetwork struct {
	count          int
	sent, received float64
}

var taskSocketOwner = regexp.MustCompile(`",pid=([0-9]+),fd=[0-9]+\)`)

// Only single-owner established TCP sockets can be attributed without
// double counting inherited descriptors. Never retain addresses or commands.
func taskSocketSample(ctx context.Context) map[string]taskSocket {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/ss", "-HntpieO", "state", "established")
	cmd.Env = []string{"LANG=C", "PATH=/usr/bin:/bin"}
	out := &boundedBuffer{max: 2 << 20}
	cmd.Stdout = out
	if cmd.Run() != nil || out.truncated {
		return nil
	}
	return parseTaskSockets(out.String())
}

func parseTaskSockets(raw string) map[string]taskSocket {
	sockets := make(map[string]taskSocket)
	for _, line := range strings.Split(raw, "\n") {
		if strings.Count(line, ",pid=") != 1 {
			continue
		}
		owner := taskSocketOwner.FindStringSubmatch(line)
		if owner == nil {
			continue
		}
		pid, err := strconv.Atoi(owner[1])
		if err != nil || pid < 1 {
			continue
		}
		s := taskSocket{owner: pid}
		_, stats, ok := strings.Cut(line, ")) ")
		if !ok {
			continue
		}
		key := ""
		hasCounters := false
		for _, v := range strings.Fields(stats) {
			name, n, _ := strings.Cut(v, ":")
			switch name {
			case "sk":
				key = n
			case "bytes_sent":
				hasCounters = true
				s.sent, err = strconv.ParseUint(n, 10, 64)
			case "bytes_received":
				hasCounters = true
				s.received, err = strconv.ParseUint(n, 10, 64)
			}
			if err != nil {
				break
			}
		}
		if cookie, e := strconv.ParseUint(key, 16, 64); e != nil || cookie == 0 || err != nil {
			continue
		}
		if _, dup := sockets[key]; dup {
			return nil
		}
		s.noCounters = !hasCounters
		sockets[key] = s
	}
	return sockets
}

// A new or idle socket can be counted even when it has no rate sample.
func taskConnectionCounts(latest map[string]taskSocket) map[int]int {
	if latest == nil {
		return nil
	}
	counts := make(map[int]int)
	for _, socket := range latest {
		counts[socket.owner]++
	}
	return counts
}

func taskNetworkRates(a, b map[string]taskSocket, elapsed time.Duration) map[int]taskNetwork {
	rates := make(map[int]taskNetwork)
	if elapsed <= 0 {
		return rates
	}
	for key, next := range b {
		old, ok := a[key]
		if !ok || old.noCounters || next.noCounters || old.owner != next.owner || old.sent > next.sent || old.received > next.received {
			continue
		}
		row := rates[next.owner]
		row.count++
		row.sent += float64(next.sent-old.sent) / elapsed.Seconds()
		row.received += float64(next.received-old.received) / elapsed.Seconds()
		rates[next.owner] = row
	}
	return rates
}
