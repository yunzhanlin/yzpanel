package core

import (
	"database/sql"
	"math"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func monitorSchema56Fixture(t *testing.T) (*sql.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "monitor.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	for table, columns := range map[string][]string{
		"monitor_settings": {"network_interface", "network_bandwidth_mbps", "network_threshold", "disk_io_threshold", "tcp_threshold", "load_threshold"},
		"monitor_samples":  {"network_percent", "disk_io_percent", "network_counters_json", "disk_busy_json"},
	} {
		for _, column := range columns {
			if _, err = s.DB.Exec(`ALTER TABLE ` + table + ` DROP COLUMN ` + column); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err = s.DB.Exec(`DELETE FROM schema_migrations WHERE version=57;UPDATE monitor_settings SET retention_days=23,cpu_threshold=63,memory_threshold=72,disk_threshold=84,trigger_seconds=45,recovery_seconds=90,revision=7,updated_at='2025-01-02T03:04:05Z';INSERT INTO monitor_samples(sampled_at,state,cpu_percent,load_1) VALUES(1700000010,'ok',81.25,0.5)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.Close() })
	return s.DB, path
}
func TestMonitorUtilizationMigrationPreservesOperatorSettingsAndOldRows(t *testing.T) {
	db, path := monitorSchema56Fixture(t)
	for i := 0; i < 2; i++ {
		if err := MigrateMonitorUtilization(db, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	s := &Store{DB: db}
	v, err := s.MonitoringSettings()
	if err != nil {
		t.Fatal(err)
	}
	if v.RetentionDays != 23 || v.CPUThreshold != 63 || v.MemoryThreshold != 72 || v.DiskThreshold != 84 || v.TriggerSeconds != 45 || v.RecoverySeconds != 90 || v.Revision != 7 || v.UpdatedAt != "2025-01-02T03:04:05Z" || v.LoadThreshold != 5 || v.TCPThreshold != 1000 || v.DiskIOThreshold != 80 || v.NetworkThreshold != 80 || v.NetworkBandwidthMbps != 0 || v.NetworkInterface != "" {
		t.Fatal("migration changed original operator configuration", v)
	}
	var preserved bool
	if err = db.QueryRow(`SELECT cpu_percent=81.25 AND load_1=0.5 AND disk_busy_json IS NULL AND network_counters_json IS NULL AND disk_io_percent IS NULL AND network_percent IS NULL FROM monitor_samples WHERE sampled_at=1700000010`).Scan(&preserved); err != nil || !preserved {
		t.Fatal("old measurements changed", err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.DB.Close()
	got, err := reopened.MonitoringSettings()
	if err != nil || !reflect.DeepEqual(v, got) {
		t.Fatal("reopen reset settings", got, err)
	}
}
func TestMonitorUtilizationMigrationRollsBackPartialDDL(t *testing.T) {
	db, _ := monitorSchema56Fixture(t)
	if _, err := db.Exec(`ALTER TABLE monitor_samples ADD COLUMN network_percent REAL`); err != nil {
		t.Fatal(err)
	}
	if err := MigrateMonitorUtilization(db, "2026-01-01T00:00:00Z"); err == nil {
		t.Fatal("conflicting schema accepted")
	}
	var n int
	for _, q := range []string{`SELECT count(*) FROM schema_migrations WHERE version=57`, `SELECT count(*) FROM pragma_table_info('monitor_settings') WHERE name='load_threshold'`, `SELECT count(*) FROM pragma_table_info('monitor_samples') WHERE name='disk_busy_json'`} {
		if err := db.QueryRow(q).Scan(&n); err != nil || n != 0 {
			t.Fatal("partial migration committed", n, err)
		}
	}
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('monitor_samples') WHERE name='network_percent'`).Scan(&n); err != nil || n != 1 {
		t.Fatal("pre-existing column changed", err)
	}
}
func TestMonitorUtilizationPersistHistoryCurrentAndUnknownBoundaries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "current.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.DB.Close() }()
	base := time.Unix(1701000000, 0)
	sample := func(n int, boot string, missing bool) MonitorSample {
		t.Helper()
		v := monitorFixture(uint64(1000+n*300), uint64(400+n*60), uint64(n*93750000), uint64(n*18750000), 40, 50, boot)
		v.DiskBusyMillis = map[string]uint64{"vda": uint64(n * 7500)}
		v.NetworkCounters = map[string]MonitorNetworkCounter{"eth0": {RX: uint64(n * 93750000), TX: uint64(n * 18750000), Physical: true, Up: true, SpeedMbps: nullable(100)}}
		if missing {
			v.DiskBusyMillis = nil
			v.NetworkCounters = nil
		}
		out, e := s.RecordMonitorSnapshot(base.Add(time.Duration(n)*15*time.Second), v)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	sample(0, "a", false)
	v := sample(1, "a", false)
	if v.DiskIOPercent == nil || *v.DiskIOPercent != 50 || v.NetworkPercent == nil || *v.NetworkPercent != 50 {
		t.Fatal("real counter utilization lost", v)
	}
	if err = s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	v = sample(2, "a", false)
	if v.DiskIOPercent == nil || *v.DiskIOPercent != 50 || v.NetworkPercent == nil || *v.NetworkPercent != 50 {
		t.Fatal("raw baseline lost on reopen", v)
	}
	for _, n := range []int{3, 4, 5} {
		v = sample(n, "a", n == 3)
		if n < 5 && (v.DiskIOPercent != nil || v.NetworkPercent != nil) {
			t.Fatal("missing/reappeared raw counters fabricated rates", n)
		}
		if n == 5 && (v.DiskIOPercent == nil || v.NetworkPercent == nil) {
			t.Fatal("fresh baseline not resumed")
		}
	}
	v = sample(6, "b", false)
	if v.DiskIOPercent != nil || v.NetworkPercent != nil {
		t.Fatal("rates crossed boot boundary")
	}
	points, e := s.MonitorHistory("1h", base.Add(time.Hour))
	if e != nil || len(points) == 0 {
		t.Fatal("missing history", e)
	}
	found := false
	for _, p := range points {
		if p.NetworkPercent != nil && p.DiskIOPercent != nil {
			found = true
		}
	}
	if !found {
		t.Fatal("utilization excluded from history")
	}
	if _, err = s.DB.Exec(`UPDATE monitor_samples SET memory_percent=2 WHERE sampled_at=?`, base.Add(90*time.Second).Unix()); err != nil {
		t.Fatal(err)
	}
	current, err := s.CurrentMonitorPoint()
	if err != nil || current == nil || current.MemoryPercent == nil || *current.MemoryPercent != 2 {
		t.Fatal("current used bucket average", current, err)
	}
	if err = s.RecordMonitorFailure(base.Add(105*time.Second), "owned missing sample"); err != nil {
		t.Fatal(err)
	}
	current, err = s.CurrentMonitorPoint()
	if err != nil || current == nil || current.Failures != 1 || current.MemoryPercent != nil || current.NetworkPercent != nil {
		t.Fatal("current silently fell back to an old successful row", current, err)
	}
}
func TestMonitorSevenThresholdsUseActualUnitsAndRecoveryBands(t *testing.T) {
	for _, metric := range []string{"cpu", "memory", "disk", "load", "tcp", "disk_io", "network"} {
		t.Run(metric, func(t *testing.T) {
			s := testStore(t)
			cfg, _ := s.MonitoringSettings()
			cfg.CPUThreshold, cfg.MemoryThreshold, cfg.DiskThreshold = 80, 80, 80
			cfg.LoadThreshold = 5
			cfg.TCPThreshold = 1000
			cfg.DiskIOThreshold, cfg.NetworkThreshold = 80, 80
			cfg.TriggerSeconds, cfg.RecoverySeconds = 15, 15
			if _, err := s.UpdateMonitoringSettings(cfg, "admin"); err != nil {
				t.Fatal(err)
			}
			base := time.Unix(1701100000, 0)
			total, idle, busy, rx := uint64(1000), uint64(500), uint64(0), uint64(0)
			sample := func(at int, value float64) {
				t.Helper()
				memory, disk, load, tcp := 20.0, 20.0, 0.5, int64(10)
				cpu, io, network := 10.0, 0.0, 0.0
				switch metric {
				case "cpu":
					cpu = value
				case "memory":
					memory = value
				case "disk":
					disk = value
				case "load":
					load = value
				case "tcp":
					tcp = int64(value)
				case "disk_io":
					io = value
				case "network":
					network = value
				}
				total += 1000
				idle += uint64(math.Round(1000 * (1 - cpu/100)))
				busy += uint64(io * 150)
				rx += uint64(network * 187500)
				v := monitorFixture(total, idle, rx, 0, memory, disk, "seven")
				v.Load1 = nullable(load)
				v.TCPConnections = &tcp
				v.DiskBusyMillis = map[string]uint64{"vda": busy}
				v.NetworkCounters = map[string]MonitorNetworkCounter{"eth0": {RX: rx, SpeedMbps: nullable(10), Physical: true, Up: true}}
				if _, err := s.RecordMonitorSnapshot(base.Add(time.Duration(at)*time.Second), v); err != nil {
					t.Fatal(err)
				}
			}
			high, band, low := 90.0, 77.0, 75.0
			if metric == "load" {
				high, band, low = 6, 4.75, 4.5
			}
			if metric == "tcp" {
				high, band, low = 1100, 970, 950
			}
			sample(0, high)
			sample(15, high)
			sample(30, high)
			original := requireMonitorMetricState(t, s, metric, "active")
			sample(45, band)
			sample(60, band)
			requireMonitorMetricState(t, s, metric, "active")
			sample(75, low)
			requireMonitorMetricState(t, s, metric, "active")
			sample(90, low)
			resolved := requireMonitorMetricState(t, s, metric, "resolved")
			if original.ID != resolved.ID || resolved.ResolvedAt != base.Add(90*time.Second).Unix() {
				t.Fatal("alert identity or recovery duration changed")
			}
		})
	}
}
