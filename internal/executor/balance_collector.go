package executor

import (
	"local/panel/internal/core"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type balanceSpan struct{ start, end int64 }
type balanceSeries struct {
	core.BalanceCounters
	spans []balanceSpan
}
type balanceCollector struct {
	mu     sync.Mutex
	since  int64
	series map[string]*balanceSeries
}

func (c *balanceCollector) started() int64 { c.mu.Lock(); defer c.mu.Unlock(); return c.since }
func (c *balanceCollector) start(at int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.since = at
	c.series = make(map[string]*balanceSeries)
}
func (c *balanceCollector) record(key string, status int, end, duration, response int64) {
	s := c.series[key]
	if s == nil {
		if len(c.series) >= 3264 {
			var oldest string
			for k, v := range c.series {
				if oldest == "" || v.Last < c.series[oldest].Last {
					oldest = k
				}
			}
			delete(c.series, oldest)
		}
		s = &balanceSeries{}
		c.series[key] = s
	}
	if duration < 1 {
		duration = 1
	}
	span := balanceSpan{end - duration, end}
	if len(s.spans) < 512 {
		s.spans = append(s.spans, span)
	} else {
		s.spans[s.Requests%512] = span
	}
	s.Requests++
	s.Last = end
	if status >= 500 || status == 499 {
		s.Errors++
	}
	if response >= 0 {
		s.Samples++
		s.TotalMS += response
	}
}
func balanceMS(raw string) int64 {
	v, e := strconv.ParseFloat(raw, 64)
	if e != nil || math.IsNaN(v) || v < 0 || v > 1e11 {
		return -1
	}
	return int64(math.Round(v * 1000))
}
func (c *balanceCollector) ingest(line string) {
	if _, body, ok := strings.Cut(line, "yzl4|"); ok {
		c.ingestStream(body)
		return
	}
	_, body, ok := strings.Cut(line, "yzlb|")
	if !ok {
		return
	}
	f := strings.Split(strings.TrimSpace(body), "|")
	if len(f) != 8 || len(f[0]) != 20 {
		return
	}
	status, e := strconv.Atoi(f[2])
	end, duration := balanceMS(f[3]), balanceMS(f[4])
	if e != nil || status < 100 || status > 599 || end <= 0 || duration < 0 {
		return
	}
	base := f[0] + ":" + f[1] + ":"
	addresses, codes, times := strings.Split(f[5], ", "), strings.Split(f[6], ", "), strings.Split(f[7], ", ")
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.since == 0 {
		return
	}
	total := int64(-1)
	if len(addresses) == len(times) && len(times) == len(codes) {
		// Nginx lists retries in chronological order. Count the client request once.
		for i, addr := range addresses {
			ms := balanceMS(times[i])
			code, err := strconv.Atoi(codes[i])
			if ms >= 0 {
				if total < 0 {
					total = 0
				}
				total += ms
			}
			if err == nil && code >= 100 && code <= 599 && addr != "-" {
				c.record(base+addr, code, end, ms, ms)
			}
		}
	}
	c.record(base, status, end, duration, total)
}
func (c *balanceCollector) snapshot(key string) core.BalanceCounters {
	c.mu.Lock()
	s := c.series[key]
	if s == nil {
		c.mu.Unlock()
		return core.BalanceCounters{}
	}
	out := s.BalanceCounters
	spans := append([]balanceSpan{}, s.spans...)
	c.mu.Unlock()
	// Half-open millisecond intervals; process completions before starts at the same instant.
	events := make([]int64, 0, len(spans)*2)
	for _, v := range spans {
		events = append(events, v.start*2+1, v.end*2)
	}
	sort.Slice(events, func(i, j int) bool { return events[i] < events[j] })
	n := 0
	for _, v := range events {
		if v&1 == 1 {
			n++
		} else {
			n--
		}
		if n > out.Peak {
			out.Peak = n
		}
	}
	return out
}
