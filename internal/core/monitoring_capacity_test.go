package core

import (
	"encoding/json"
	"testing"
	"time"
)

func TestMonitorHistoryKeepsRealCapacitiesAndUnknownValues(t *testing.T) {
	s := testStore(t)
	base := time.Unix(1700000010, 0)
	const gib = uint64(1 << 30)
	for i, sizes := range [][2]uint64{{6 * gib, 16 * gib}, {8 * gib, 32 * gib}} {
		v := monitorFixture(1000+uint64(i)*100, 400+uint64(i)*20, 1000, 2000, 40, 28, "capacity-boot")
		v.MemoryUsed, v.MemoryTotal = sizes[0], sizes[1]
		v.MemoryPercent = float64(sizes[0]) * 100 / float64(sizes[1])
		v.DiskUsed, v.DiskTotal = 56*gib, 200*gib
		if _, err := s.RecordMonitorSnapshot(base.Add(time.Duration(i)*time.Second), v); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RecordMonitorFailure(base.Add(2*time.Second), "real missing sample"); err != nil {
		t.Fatal(err)
	}
	// Historic records without capacity must stay unknown, even when a percent exists.
	if _, err := s.DB.Exec(`INSERT INTO monitor_samples(sampled_at,state,memory_percent) VALUES(?,'ok',46)`, base.Add(30*time.Second).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordMonitorFailure(base.Add(45*time.Second), "entire bucket unavailable"); err != nil {
		t.Fatal(err)
	}
	var schemaBefore, samplesBefore int
	s.DB.QueryRow(`SELECT max(version) FROM schema_migrations`).Scan(&schemaBefore)
	s.DB.QueryRow(`SELECT count(*) FROM monitor_samples`).Scan(&samplesBefore)
	points, err := s.MonitorHistory("1h", base.Add(time.Minute))
	if err != nil || len(points) != 3 {
		t.Fatal(points, err)
	}
	p := points[0]
	if p.Samples != 3 || p.Failures != 1 {
		t.Fatal("failure bucket changed", p)
	}
	want := map[string]struct {
		got   *float64
		value float64
	}{
		"used": {p.MemoryUsed, float64(7 * gib)}, "total": {p.MemoryTotal, float64(24 * gib)},
		"available": {p.MemoryAvailable, float64(17 * gib)},
		"disk_used": {p.DiskUsed, float64(56 * gib)}, "disk_total": {p.DiskTotal, float64(200 * gib)},
	}
	for name, item := range want {
		if item.got == nil || *item.got != item.value {
			t.Fatalf("%s: %v expected %v", name, item.got, item.value)
		}
	}
	if p.MemoryPercent == nil || *p.MemoryPercent != 31.25 {
		t.Fatal("capacity fabricated from aggregate percent", p)
	}
	for _, p := range points[1:] {
		if p.MemoryUsed != nil || p.MemoryTotal != nil || p.MemoryAvailable != nil || p.DiskUsed != nil || p.DiskTotal != nil {
			t.Fatal("missing capacity fabricated as zero", p)
		}
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err = json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"memory_used", "memory_total", "memory_available", "disk_used", "disk_total"} {
			if value, present := body[key]; !present || value != nil {
				t.Fatal("unknown JSON field not explicit null", key, string(raw))
			}
		}
	}
	var schemaAfter, samplesAfter int
	s.DB.QueryRow(`SELECT max(version) FROM schema_migrations`).Scan(&schemaAfter)
	s.DB.QueryRow(`SELECT count(*) FROM monitor_samples`).Scan(&samplesAfter)
	if schemaAfter != schemaBefore || samplesAfter != samplesBefore {
		t.Fatal("history query mutated retained samples or schema")
	}
}
