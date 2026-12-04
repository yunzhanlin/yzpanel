//go:build linux

package executor

import (
	"context"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWAFRealtimeCountsCompletedSecondsAndKeepsUnverifiedCoverageVisible(t *testing.T) {
	dir := t.TempDir()
	owned, linked, missing := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	end := time.Date(2026, 12, 4, 2, 0, 0, 0, time.UTC)
	log := filepath.Join(dir, "panel-"+owned+".access.log")
	var lines strings.Builder
	for _, seconds := range []int{-30, -20, -10, -10, -1, 0, 1} {
		fmt.Fprintf(&lines, "{\"time\":%q,\"bytes\":120}\n", end.Add(time.Duration(seconds)*time.Second).Format(time.RFC3339))
	}
	if err := os.WriteFile(log, []byte(lines.String()), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(log, filepath.Join(dir, "panel-"+linked+".access.log")); err != nil {
		t.Fatal(err)
	}
	sample, err := sampleWAFRequests(context.Background(), dir, []string{owned, linked, missing}, end.Add(time.Millisecond))
	if err != nil || sample.Read != 1 || !sample.Partial || len(sample.Seconds) != core.WAFTrafficWindow ||
		sample.Seconds[0] != 1 || sample.Seconds[10] != 2 || sample.Seconds[19] != 1 {
		t.Fatalf("unexpected sample %+v, %v", sample, err)
	}
	if validWAFSampleSites([]string{owned, owned}) {
		t.Fatal("duplicate site identifiers would count a log twice")
	}
}
