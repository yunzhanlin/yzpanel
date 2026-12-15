package core

import "testing"

func TestLegacyPHP8PoolBounds(t *testing.T) {
	zero, bad := int64(0), int64(-1)
	if !(LegacyPHP8Pool{Workers: 2, RSSKiB: 1024, Queue: &zero}).Valid() || !(LegacyPHP8Pool{}).Valid() {
		t.Fatal("zero or missing queue rejected")
	}
	for _, p := range []LegacyPHP8Pool{{Workers: -1}, {Workers: 513}, {RSSKiB: 1}, {Queue: &bad}, {Workers: 1, RSSKiB: -1}} {
		if p.Valid() {
			t.Fatal("invalid FPM observation", p)
		}
	}
}

func TestLegacyPoolSampleRejectsInconsistentCounters(t *testing.T) {
	sample := LegacyFPMStatus{Total: 2, Active: 1, Idle: 1, Accepted: 10}
	pool := LegacyPHP8Pool{Workers: 2, Status: &sample}
	if !pool.Valid() {
		t.Fatal("valid sample")
	}
	sample.Slow = 11
	if pool.Valid() {
		t.Fatal("slow exceeds accepted")
	}
	sample.Slow = 0
	sample.Idle = 2
	if pool.Valid() {
		t.Fatal("worker mismatch")
	}
}

func TestLegacyFPMOptionalPeaks(t *testing.T) {
	zero, start := int64(0), int64(1700000000)
	sample := LegacyFPMStatus{Total: 2, Active: 1, Idle: 1, Accepted: 10, PeakQueue: &zero, MaxChildrenReached: &zero, StartedAt: &start}
	pool := LegacyPHP8Pool{Workers: 2, Status: &sample}
	if !pool.Valid() {
		t.Fatal("valid zero counters rejected")
	}
	for _, bad := range []int64{-1, 1 << 53} {
		sample.QueueCapacity = &bad
		if pool.Valid() {
			t.Fatal("invalid queue length accepted")
		}
	}
	sample.QueueCapacity = nil
	sample.StartedAt = &zero
	if pool.Valid() {
		t.Fatal("invalid timestamp accepted")
	}
}
