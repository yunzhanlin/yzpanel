//go:build linux

package executor

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func monitoringSchemaFixture(t *testing.T, sourceSchema, targetSchema int) ([]byte, string) {
	t.Helper()
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "source.db")
	s, err := core.OpenStore(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	restoreRecoveryScheduleV60Fixture(t, s.DB)
	// This is a real pre-58 schema, not a current table with an older label.
	if _, err = s.DB.Exec(`DROP TABLE security_ssh_requests;DROP TABLE notification_deliveries;DROP TABLE notification_mail_state;DROP TABLE notification_channels;ALTER TABLE notifications DROP COLUMN in_app`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"abnormal_alerts", "login_notifications"} {
		if _, err = s.DB.Exec(`ALTER TABLE notification_settings DROP COLUMN ` + name); err != nil {
			t.Fatal(err)
		}
	}
	for table, columns := range map[string][]string{
		"monitor_settings": {"network_interface", "network_bandwidth_mbps", "network_threshold", "disk_io_threshold", "tcp_threshold", "load_threshold"},
		"monitor_samples":  {"network_percent", "disk_io_percent", "network_counters_json", "disk_busy_json"},
	} {
		for _, name := range columns {
			if _, err = s.DB.Exec(`ALTER TABLE ` + table + ` DROP COLUMN ` + name); err != nil {
				t.Fatal(err)
			}
		}
	}
	if sourceSchema == 55 {
		for _, name := range []string{"tcp_connections", "cpu_system_percent", "cpu_user_percent", "cpu_system_ticks", "cpu_user_ticks"} {
			if _, err = s.DB.Exec(`ALTER TABLE monitor_samples DROP COLUMN ` + name); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err = s.DB.Exec(`DELETE FROM schema_migrations WHERE version>?;INSERT INTO monitor_samples(sampled_at,state,cpu_percent) VALUES(1700000010,'ok',81.25)`, sourceSchema); err != nil {
		t.Fatal(err)
	}
	var actual int
	if err = s.DB.QueryRow(`SELECT max(version) FROM schema_migrations`).Scan(&actual); err != nil || actual != sourceSchema {
		t.Fatal("source fixture schema differs", actual, err)
	}
	if err = s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	livePath := filepath.Join(dir, "live.db")
	if err = os.WriteFile(livePath, source, 0600); err != nil {
		t.Fatal(err)
	}
	live, err := sql.Open("sqlite", livePath)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Format(time.RFC3339)
	if sourceSchema < 56 && targetSchema >= 56 {
		if err = core.MigrateMonitorAccounting(live, at); err != nil {
			t.Fatal(err)
		}
	}
	if sourceSchema < 57 && targetSchema >= 57 {
		if err = core.MigrateMonitorUtilization(live, at); err != nil {
			t.Fatal(err)
		}
	}
	if err = live.Close(); err != nil {
		t.Fatal(err)
	}
	return source, livePath
}

func TestRecoveryCoreKnownMonitorMigrationChain(t *testing.T) {
	for _, pair := range [][2]int{{55, 56}, {55, 57}, {56, 57}, {56, 56}} {
		t.Run(fmt.Sprintf("%d-to-%d", pair[0], pair[1]), func(t *testing.T) {
			source, path := monitoringSchemaFixture(t, pair[0], pair[1])
			before := bytes.Clone(source)
			live, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				if err = verifyRecoveryCoreDatabase(context.Background(), source, live); err != nil {
					t.Fatal("legitimate monitoring migration must preserve completed recovery", err)
				}
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(source, before) || !bytes.Equal(live, after) {
				t.Fatal("verification mutated authenticated source or live database", err)
			}
		})
	}
}

func TestRecoveryCoreKnownMonitorUpgradeRejectsUnrelatedChanges(t *testing.T) {
	for _, tc := range []struct{ name, query string }{
		{"original-migration-row", `UPDATE schema_migrations SET applied_at='2020-01-01T00:00:00Z' WHERE version=55`},
		{"unknown-migration", `INSERT INTO schema_migrations VALUES(63,'2026-01-01T00:00:00Z')`},
		{"invalid-new-migration-date", `UPDATE schema_migrations SET applied_at='not-a-date' WHERE version=56`},
		{"future-new-migration-date", `UPDATE schema_migrations SET applied_at=strftime('%Y-%m-%dT%H:%M:%SZ','now','+1 hour') WHERE version=56`},
		{"invalid-utilization-date", `UPDATE schema_migrations SET applied_at='not-a-date' WHERE version=57`},
		{"backwards-utilization-date", `UPDATE schema_migrations SET applied_at='2000-01-01T00:00:00Z' WHERE version=57`},
		{"future-utilization-date", `UPDATE schema_migrations SET applied_at=strftime('%Y-%m-%dT%H:%M:%SZ','now','+1 hour') WHERE version=57`},
		{"new-operator-setting", `UPDATE monitor_settings SET network_bandwidth_mbps=25 WHERE id=1`},
		{"extra-settings-column", `ALTER TABLE monitor_settings ADD COLUMN unexpected INTEGER`},
		{"different-monitor-schema", `ALTER TABLE monitor_samples DROP COLUMN cpu_user_ticks`},
		{"extra-monitor-column", `ALTER TABLE monitor_samples ADD COLUMN unexpected INTEGER`},
		{"administrator-configuration", `UPDATE monitor_settings SET cpu_threshold=1 WHERE id=1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, path := monitoringSchemaFixture(t, 55, 57)
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = db.Exec(tc.query); err != nil {
				t.Fatal(err)
			}
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
			live, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = verifyRecoveryCoreDatabase(context.Background(), source, live); err == nil {
				t.Fatal("unrelated configuration/schema drift accepted", tc.name)
			}
		})
	}
}
