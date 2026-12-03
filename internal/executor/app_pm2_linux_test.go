//go:build linux

package executor

import (
	"context"
	"testing"
)

func TestPM2LimitsAndActualPortReadiness(t *testing.T) {
	for _, v := range [][2]int{{0, 0}, {8, 128}, {1, 1024}} {
		if _, _, err := pm2Limits(v[0], v[1]); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range [][2]int{{-1, 256}, {9, 64}, {8, 256}, {1, 63}, {1, 1025}} {
		if _, _, err := pm2Limits(v[0], v[1]); err == nil {
			t.Fatal("unsafe limits accepted", v)
		}
	}
	fixture := pm2OwnedListenerTestFixture(t)
	if err := fixture.s.pm2Ready(context.Background(), fixture.unit, fixture.app.Port); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := fixture.s.pm2Ready(ctx, fixture.unit, 1); err == nil {
		t.Fatal("cancelled or unavailable application accepted")
	}
}
