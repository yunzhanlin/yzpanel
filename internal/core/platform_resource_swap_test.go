package core

import (
	"context"
	"testing"
	"time"

	"local/panel/internal/appcatalog"
)

func TestPlatformSwapCounters(t *testing.T) {
	for _, tc := range []struct {
		name, data  string
		total, free uint64
	}{
		{"configured", "SwapTotal: 128 kB\nSwapFree: 32 kB\n", 128 * 1024, 32 * 1024},
		{"disabled", "SwapTotal: 0 kB\nSwapFree: 0 kB\n", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			total, free, ok := parsePlatformSwapCounters(tc.data)
			if !ok || total != tc.total || free != tc.free {
				t.Fatal(total, free, ok)
			}
		})
	}
	for _, raw := range []string{
		"SwapTotal: 32 kB", "SwapTotal: 0 kB\nSwapFree: 1 kB", "SwapTotal: 1 bytes\nSwapFree: 0 kB",
		"SwapTotal: 1 kB\nSwapTotal: 1 kB\nSwapFree: 0 kB",
		"SwapTotal: 18446744073709551615 kB\nSwapFree: 0 kB",
	} {
		if _, _, ok := parsePlatformSwapCounters(raw); ok {
			t.Fatalf("invalid counters: %q", raw)
		}
	}
}

func TestPlatformAgentProjectsLocalMetricsAndOptionalSwap(t *testing.T) {
	at := time.Now()
	report := platformHealthFixture(at)
	snapshot := report["health"].(map[string]any)
	snapshot["cpu_available"], snapshot["cpu_percent"] = false, float64(0)
	snapshot["network_addresses"] = []string{"192.0.2.20"}
	snapshot["cpu_user_ticks"] = 1
	snapshot["swap_total"], snapshot["swap_free"] = 2048, 1536
	report["health"] = platformAgentHealth(snapshot)
	health := report["health"].(map[string]any)
	for _, key := range []string{"network_addresses", "cpu_user_ticks", "swap_total", "swap_free"} {
		if _, present := health[key]; present {
			t.Fatalf("legacy agent leaked non-protocol field %s", key)
		}
	}
	if _, _, err := decodePlatformHealth(platformHealthRaw(t, report), at, at); err != nil || health["cpu_percent"] != nil {
		t.Fatalf("legacy wire contract rejected or CPU zero invented: %v", err)
	}
	readSwap := func() *float64 {
		t.Helper()
		got, _, err := decodePlatformHealth(platformHealthRaw(t, report), at, at)
		if err != nil {
			t.Fatal(err)
		}
		value, _ := platformResourceValue(map[string]any{"healthy": true, "report": got}, "swap")
		return value
	}
	if readSwap() != nil {
		t.Fatal("older peer created a false Swap sample")
	}
	health["swap_total"], health["swap_free"] = 0, 0
	if readSwap() != nil {
		t.Fatal("disabled Swap created a false sample")
	}
	health["swap_total"], health["swap_free"] = 2048, 1536
	if value := readSwap(); value == nil || *value != 25 {
		t.Fatal("real Swap usage was not decoded")
	}
	delete(health, "swap_free")
	if _, _, err := decodePlatformHealth(platformHealthRaw(t, report), at, at); err == nil {
		t.Fatal("partial negotiated counters accepted")
	}
}

func TestPlatformSwapRuleKeepsVersionedHistory(t *testing.T) {
	a, actor := platformTransactionFixture(t)
	ctx := context.Background()
	installation := ID()
	host := platformInput(t, a, "add")
	rule := platformResourceRuleInput{Host: host.ResourceID, HostSHA: host.ExpectedSHA, Metric: "swap", Threshold: 80, Hold: 30, Enabled: true}
	if err := a.Store.savePlatformResourceRule(ctx, actor, installation, rule, false); err != nil {
		t.Fatal(err)
	}
	old := platformResourceMetricsForVersion(appcatalog.PlatformLoadAlertsVersion)
	if rules, err := a.Store.platformResourceRules(ctx, installation, old); err != nil || len(rules) != 0 || !old.Load {
		t.Fatal("1.3.4 must keep load access and hide Swap", rules, err)
	}
	current := platformResourceMetricsForVersion(appcatalog.PlatformSwapAlertsVersion)
	rules, err := a.Store.platformResourceRules(ctx, installation, current)
	if err != nil || len(rules) != 1 || !current.Load || !current.Swap {
		t.Fatal(rules, err)
	}
	now := time.Now().Unix()
	for i, sample := range []float64{91, 92, 74, 74} {
		at := now + int64(i)*30
		if err := a.Store.evaluatePlatformResource(ctx, installation, rules[0], at, at, &sample); err != nil {
			t.Fatal(err)
		}
	}
	got, err := a.Store.platformResourceHistory(ctx, installation, platformResourceHistoryQuery{}, current)
	if err != nil || len(got) != 1 || got[0].State != "resolved" || got[0].Peak != 92 {
		t.Fatal(got, err)
	}
	if !PlatformMaintenanceKeepsInstallation(appcatalog.PlatformLoadAlertsVersion, appcatalog.PlatformSwapAlertsVersion) ||
		PlatformMaintenanceKeepsInstallation(appcatalog.PlatformSwapAlertsVersion, appcatalog.PlatformLoadAlertsVersion) {
		t.Fatal("upgrade must keep the original instance without granting a rollback")
	}
}
