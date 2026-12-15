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
