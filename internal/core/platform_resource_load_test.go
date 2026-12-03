package core

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"
)

func TestPlatformResourceLoadUsesVerifiedWindowAndMatchingSample(t *testing.T) {
	at := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	health := map[string]any{"load": "1.25 / 2.50 / 104.75", "load_1": 1.25, "sampled_at": at.Format(time.RFC3339)}
	row := map[string]any{"healthy": true, "report": map[string]any{"health": health}}
	for metric, expected := range map[string]float64{"load_1": 1.25, "load_5": 2.50, "load_15": 104.75} {
		value, sampled := platformResourceValue(row, metric)
		if value == nil || *value != expected || sampled != at.Unix() {
			t.Fatalf("window %s missing or mislabeled: %v at %d", metric, value, sampled)
		}
	}
	for _, invalid := range []string{"1.25 / 2.50", "1.25 / -1 / 3", "1.25 / NaN / 3", "1.25 / 2.5 / 1000001", "0.01 / 2.5 / 3"} {
		health["load"] = invalid
		if value, _ := platformResourceValue(row, "load_5"); value != nil {
			t.Fatalf("invalid peer load input used: %q", invalid)
		}
	}
	health["load"] = "1.25 / 2.50 / 104.75"
	health["load_1"] = math.NaN()
	if value, _ := platformResourceValue(row, "load_15"); value != nil {
		t.Fatal("typed one-minute cross-check accepted non-finite measurement")
	}
}

func TestPlatformResourceRawLoadTriggersAndRecoversWithOriginalData(t *testing.T) {
	a, actor := platformTransactionFixture(t)
	db, ctx := a.Store, context.Background()
	installation := ID()
	host := platformInput(t, a, "add")
	load := platformResourceRuleInput{Host: host.ResourceID, HostSHA: host.ExpectedSHA,
		Metric: "load_5", Threshold: 128, Hold: 30, Enabled: true}
	if err := db.savePlatformResourceRule(ctx, actor, installation, load, false); err != nil {
		t.Fatal(err)
	}
	rules, err := db.platformResourceRules(ctx, installation, platformResourceMetrics{Load: true})
	if err != nil || len(rules) != 1 {
		t.Fatal(rules, err)
	}
	now := time.Now().Unix()
	observe := func(offset int64, value float64) {
		t.Helper()
		if err := db.evaluatePlatformResource(ctx, installation, rules[0], now+offset, now+offset, &value); err != nil {
			t.Fatal(err)
		}
	}
	checkHistory := func(state string) {
		t.Helper()
		got, err := db.platformResourceHistory(ctx, installation, platformResourceHistoryQuery{}, platformResourceMetrics{Load: true})
		if err != nil || len(got) != 1 || got[0].State != state || got[0].Peak != 150 {
			t.Fatalf("expected %s and observed raw load peak: %+v %v", state, got, err)
		}
	}
	observe(0, 150)
	observe(30, 142)
	checkHistory("active")
	observe(60, 120)
	observe(90, 120)
	checkHistory("active") // above the 90% recovery level
	observe(120, 110)
	observe(150, 110)
	checkHistory("resolved")
	previous, err := db.platformResourceHistory(ctx, installation, platformResourceHistoryQuery{}, platformResourceMetrics{})
	if err != nil || len(previous) != 0 {
		t.Fatalf("legacy history included newer raw-load rows: %+v %v", previous, err)
	}
	var message string
	if err := db.DB.QueryRowContext(ctx, `SELECT message FROM notifications WHERE source='app:platform-resource'`).Scan(&message); err != nil ||
		!strings.Contains(message, "5 分钟平均负载") || !strings.Contains(message, "128.00") || strings.Contains(message, "%") {
		t.Fatalf("notification has incorrect units: %q %v", message, err)
	}
}

func TestPlatformResourceLoadMigrationRetainsRuleSamplesAndStreaks(t *testing.T) {
	s := testStore(t)
	if _, err := s.DB.Exec(`DELETE FROM platform_resource_swap_schema;
INSERT INTO platform_resource_rules VALUES('original-rule','owned-installation','owned-host','original-host-sha',
 'cpu',90,60,1,5,94.75,1796000000,1796000001,1795999985,0,98.5);
CREATE TABLE platform_resource_rules_v3(fixture_collision INTEGER);`); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		var row string
		if err := s.DB.QueryRow(`SELECT id||'|'||installation_id||'|'||host_id||'|'||host_sha||'|'||metric||
 '|'||threshold||'|'||hold_seconds||'|'||enabled||'|'||revision||'|'||observed_value||'|'||sampled_at||'|'||
 observed_at||'|'||above_since||'|'||clear_since||'|'||above_peak FROM platform_resource_rules`).Scan(&row); err != nil ||
			row != "original-rule|owned-installation|owned-host|original-host-sha|cpu|90.0|60|1|5|94.75|1796000000|1796000001|1795999985|0|98.5" {
			t.Fatalf("original rule changed: %q %v", row, err)
		}
	}
	if err := s.migratePlatformResourceMetrics(); err == nil {
		t.Fatal("migration reused an unknown table")
	}
	check()
	if _, err := s.DB.Exec(`DROP TABLE platform_resource_rules_v3`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := s.migratePlatformResourceMetrics(); err != nil {
			t.Fatal(err)
		}
		check()
	}
}
