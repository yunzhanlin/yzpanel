//go:build linux

package executor

import (
	"strings"
	"testing"
)

func TestRedisLoadUsesOnlyCompleteINFOCounters(t *testing.T) {
	info := strings.Join([]string{
		"# Server", "uptime_in_seconds:24", "# Stats", "instantaneous_ops_per_sec:0",
		"total_commands_processed:19", "keyspace_hits:8", "keyspace_misses:5", "evicted_keys:2",
	}, "\r\n")
	extra := info + "\r\nused_memory_rss:2048\r\nmem_fragmentation_ratio:1.37\r\ntotal_connections_received:90\r\nlatest_fork_usec:0"
	sample := parseRedisLoad(extra)
	if sample == nil || sample.ResidentBytes == nil || *sample.ResidentBytes != 2048 ||
		sample.FragmentationRatio == nil || *sample.FragmentationRatio != 1.37 ||
		sample.TotalConnections == nil || *sample.TotalConnections != 90 ||
		sample.LatestForkUsec == nil || *sample.LatestForkUsec != 0 {
		t.Fatalf("unexpected extended counters: %+v", sample)
	}
	for _, value := range []string{"NaN", "+Inf", "-1", "", "1.0\r\nmem_fragmentation_ratio:1"} {
		if parseRedisLoad(info+"\r\nmem_fragmentation_ratio:"+value) != nil {
			t.Fatalf("accepted invalid ratio %q", value)
		}
	}
	load := parseRedisLoad(info)
	if load == nil || load.UptimeSeconds != 24 || load.CommandsPerSec != 0 || load.TotalCommands != 19 || load.CacheHits != 8 || load.CacheMisses != 5 || load.EvictedKeys != 2 {
		t.Fatalf("unexpected load sample %+v", load)
	}
	if load.PeakMemoryBytes != nil || load.ExpiredKeys != nil || load.RejectedConnections != nil {
		t.Fatal("omitted metrics became sampled zero counters")
	}
	counters := info + "\r\nused_memory_peak:1234\r\nrejected_connections:0\r\nexpired_keys:3"
	full := parseRedisLoad(counters)
	if full == nil || full.PeakMemoryBytes == nil || *full.PeakMemoryBytes != 1234 ||
		full.ExpiredKeys == nil || *full.ExpiredKeys != 3 || full.RejectedConnections == nil || *full.RejectedConnections != 0 {
		t.Fatalf("native counters were lost: %+v", full)
	}
	for _, invalid := range []string{
		strings.Replace(info, "evicted_keys:2", "", 1),
		strings.Replace(info, "evicted_keys:2", "evicted_keys:-1", 1),
		strings.Replace(info, "evicted_keys:2", "evicted_keys:9007199254740992", 1),
		info + "\r\nkeyspace_hits:1",
		counters + "\r\nrejected_connections:1",
		strings.Replace(counters, "expired_keys:3", "expired_keys:-1", 1),
	} {
		if parseRedisLoad(invalid) != nil {
			t.Fatal("incomplete or malformed INFO reported a load sample")
		}
	}
}
