package core

import (
	"database/sql"
	"encoding/json"
	"math"
	"path/filepath"
	"testing"
	"time"
)

func accountingFixture(total, idle, user, system uint64, tcp int64) MonitorSnapshot {
	v := monitorFixture(total, idle, 1000, 2000, 40, 50, "accounting-boot")
	v.CPUUserTicks, v.CPUSystemTicks, v.TCPConnections = &user, &system, &tcp
	return v
}

func TestMonitorAccountingPersistsComponentsAcrossStoreRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1700000010, 0)
	first, err := s.RecordMonitorSnapshot(base, accountingFixture(1000, 400, 300, 200, 7))
	if err != nil || first.CPUUserPercent != nil || first.CPUSystemPercent != nil || first.TCPConnections == nil || *first.TCPConnections != 7 {
		t.Fatal("first sample must keep actual TCP and unknown CPU rates", first, err)
	}
	if err = s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	second, err := s.RecordMonitorSnapshot(base.Add(15*time.Second), accountingFixture(1300, 460, 420, 260, 0))
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]struct {
		got  *float64
		want float64
	}{"total": {second.CPUPercent, 80}, "user": {second.CPUUserPercent, 40}, "system": {second.CPUSystemPercent, 20}} {
		if v.got == nil || math.Abs(*v.got-v.want) > 0.00001 {
			t.Fatal(name, v)
		}
	}
	if second.TCPConnections == nil || *second.TCPConnections != 0 {
		t.Fatal("real TCP zero lost", second)
	}
	points, err := s.MonitorHistory("1h", base.Add(time.Minute))
	if err != nil || len(points) != 2 {
		t.Fatal(points, err)
	}
	last := points[1]
	if last.CPUUserPercent == nil || *last.CPUUserPercent != 40 || last.CPUSystemPercent == nil || *last.CPUSystemPercent != 20 || last.TCPConnections == nil || *last.TCPConnections != 0 {
		t.Fatal("persisted history changed", last)
	}
	if points[0].CPUUserPercent != nil || points[0].CPUSystemPercent != nil {
		t.Fatal("first rate invented", points[0])
	}
}

func TestMonitorAccountingNeverDerivesAcrossBootResetGapOrUnknown(t *testing.T) {
	for _, tc := range []struct {
		name      string
		second    MonitorSnapshot
		seconds   int64
		wantTotal bool
	}{
		{"boot", func() MonitorSnapshot {
			v := accountingFixture(1300, 460, 420, 260, 0)
			v.BootID = "new-boot"
			return v
		}(), 15, false},
		{"long-gap", accountingFixture(1300, 460, 420, 260, 0), 121, false},
		{"total-reset", accountingFixture(100, 20, 20, 10, 0), 15, false},
		{"user-reset", accountingFixture(1300, 460, 200, 260, 0), 15, true},
		{"system-reset", accountingFixture(1300, 460, 420, 100, 0), 15, true},
		{"component-delta-exceeds-busy", accountingFixture(1300, 460, 600, 240, 0), 15, true},
		{"no-ticks", accountingFixture(1000, 400, 300, 200, 0), 15, false},
		{"missing-components", monitorFixture(1300, 460, 1000, 2000, 40, 50, "accounting-boot"), 15, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			base := time.Unix(1700000010, 0)
			if _, err := s.RecordMonitorSnapshot(base, accountingFixture(1000, 400, 300, 200, 7)); err != nil {
				t.Fatal(err)
			}
			got, err := s.RecordMonitorSnapshot(base.Add(time.Duration(tc.seconds)*time.Second), tc.second)
			if err != nil || got.CPUUserPercent != nil || got.CPUSystemPercent != nil || (got.CPUPercent != nil) != tc.wantTotal {
				t.Fatal("invalid component rate", got, err)
			}
		})
	}
}

func TestMonitorAccountingKeepsMeasuredZeroAndOldOrFailedUnknown(t *testing.T) {
	s := testStore(t)
	base := time.Unix(1700000010, 0)
	if _, err := s.RecordMonitorSnapshot(base, accountingFixture(1000, 400, 300, 200, 7)); err != nil {
		t.Fatal(err)
	}
	got, err := s.RecordMonitorSnapshot(base.Add(15*time.Second), accountingFixture(1300, 460, 300, 200, 0))
	if err != nil || got.CPUUserPercent == nil || *got.CPUUserPercent != 0 || got.CPUSystemPercent == nil || *got.CPUSystemPercent != 0 {
		t.Fatal("measured zero lost", got, err)
	}
	if _, err = s.DB.Exec(`INSERT INTO monitor_samples(sampled_at,state,cpu_percent) VALUES(?,'ok',80)`, base.Add(30*time.Second).Unix()); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordMonitorFailure(base.Add(45*time.Second), "unavailable"); err != nil {
		t.Fatal(err)
	}
	points, err := s.MonitorHistory("1h", base.Add(time.Minute))
	if err != nil || len(points) != 4 {
		t.Fatal(points, err)
	}
	for _, p := range points[2:] {
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err = json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"cpu_user_percent", "cpu_system_percent", "tcp_connections"} {
			if value, present := body[key]; !present || value != nil {
				t.Fatal("unknown field must be explicit null", key, string(raw))
			}
		}
	}
}

func TestMonitorAccountingRejectsInvalidRawValuesWithoutInserting(t *testing.T) {
	s := testStore(t)
	for i, v := range []MonitorSnapshot{
		accountingFixture(1000, 400, 601, 0, 0), accountingFixture(1000, 400, 300, 301, 0),
		accountingFixture(1000, 400, 300, 200, -1), accountingFixture(1000, 400, 300, 200, 2000001),
		accountingFixture(1<<63, 400, 300, 200, 0),
		func() MonitorSnapshot {
			v := accountingFixture(1000, 400, 300, 200, 0)
			v.CPUSystemTicks = nil
			return v
		}(),
	} {
		if _, err := s.RecordMonitorSnapshot(time.Unix(1700000010+int64(i)*15, 0), v); err == nil {
			t.Fatal("invalid sample accepted", i)
		}
	}
	var count int
	if err := s.DB.QueryRow(`SELECT count(*) FROM monitor_samples`).Scan(&count); err != nil || count != 0 {
		t.Fatal("invalid samples inserted", count, err)
	}
}

func TestMonitorAccountingMigrationKeepsLegacyDataAndIsAtomic(t *testing.T) {
	for _, collision := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy55", true: "rollback"}[collision], func(t *testing.T) {
			db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			_, err = db.Exec(`CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,applied_at TEXT);INSERT INTO schema_migrations VALUES(55,'original');CREATE TABLE monitor_samples(sampled_at INTEGER,state TEXT,cpu_percent REAL,memory_used INTEGER);INSERT INTO monitor_samples VALUES(1700000010,'ok',81.25,1024);`)
			if err != nil {
				t.Fatal(err)
			}
			if collision {
				if _, err = db.Exec(`ALTER TABLE monitor_samples ADD COLUMN cpu_system_ticks INTEGER`); err != nil {
					t.Fatal(err)
				}
			}
			s := &Store{DB: db}
			err = s.migrateMonitorAccounting()
			if (err != nil) != collision {
				t.Fatal("migration result", err)
			}
			var count int
			if err = db.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=56`).Scan(&count); err != nil || count != map[bool]int{false: 1, true: 0}[collision] {
				t.Fatal(count, err)
			}
			var at int64
			var state string
			var cpu float64
			var memory int
			if err = db.QueryRow(`SELECT sampled_at,state,cpu_percent,memory_used FROM monitor_samples`).Scan(&at, &state, &cpu, &memory); err != nil || at != 1700000010 || state != "ok" || cpu != 81.25 || memory != 1024 {
				t.Fatal("legacy changed", err)
			}
			if collision {
				if _, err = db.Query(`SELECT cpu_user_ticks FROM monitor_samples`); err == nil {
					t.Fatal("partial migration committed")
				}
			} else {
				if err = s.migrateMonitorAccounting(); err != nil {
					t.Fatal("migration replay", err)
				}
				var a, b, c, d, e any
				if err = db.QueryRow(`SELECT cpu_user_ticks,cpu_system_ticks,cpu_user_percent,cpu_system_percent,tcp_connections FROM monitor_samples`).Scan(&a, &b, &c, &d, &e); err != nil || a != nil || b != nil || c != nil || d != nil || e != nil {
					t.Fatal("legacy metrics fabricated", a, b, c, d, e, err)
				}
			}
		})
	}
}
