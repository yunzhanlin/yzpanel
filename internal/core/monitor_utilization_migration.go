package core

import (
	"database/sql"
	"errors"
	"time"
)

func (s *Store) migrateMonitorUtilization() error { return MigrateMonitorUtilization(s.DB, Now()) }

// MigrateMonitorUtilization is shared with the private recovery comparison.
// Existing operator settings and old samples keep their original values.
func MigrateMonitorUtilization(db *sql.DB, appliedAt string) error {
	if len(appliedAt) > 40 {
		return errors.New("invalid utilization migration time")
	}
	if _, err := time.Parse(time.RFC3339, appliedAt); err != nil {
		return errors.New("invalid utilization migration time")
	}
	var applied int
	if err := db.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=57`).Scan(&applied); err != nil {
		return err
	}
	if applied > 0 {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`ALTER TABLE monitor_settings ADD COLUMN load_threshold REAL NOT NULL DEFAULT 5 CHECK(load_threshold>0 AND load_threshold<=1000000);
ALTER TABLE monitor_settings ADD COLUMN tcp_threshold INTEGER NOT NULL DEFAULT 1000 CHECK(tcp_threshold BETWEEN 1 AND 2000000);
ALTER TABLE monitor_settings ADD COLUMN disk_io_threshold REAL NOT NULL DEFAULT 80 CHECK(disk_io_threshold BETWEEN 1 AND 100);
ALTER TABLE monitor_settings ADD COLUMN network_threshold REAL NOT NULL DEFAULT 80 CHECK(network_threshold BETWEEN 1 AND 100);
ALTER TABLE monitor_settings ADD COLUMN network_bandwidth_mbps REAL NOT NULL DEFAULT 0 CHECK(network_bandwidth_mbps BETWEEN 0 AND 1000000);
ALTER TABLE monitor_settings ADD COLUMN network_interface TEXT NOT NULL DEFAULT '' CHECK(length(network_interface)<=15);
ALTER TABLE monitor_samples ADD COLUMN disk_busy_json TEXT CHECK(disk_busy_json IS NULL OR (json_valid(disk_busy_json) AND length(disk_busy_json)<=65536));
ALTER TABLE monitor_samples ADD COLUMN network_counters_json TEXT CHECK(network_counters_json IS NULL OR (json_valid(network_counters_json) AND length(network_counters_json)<=65536));
ALTER TABLE monitor_samples ADD COLUMN disk_io_percent REAL CHECK(disk_io_percent BETWEEN 0 AND 100);
ALTER TABLE monitor_samples ADD COLUMN network_percent REAL CHECK(network_percent BETWEEN 0 AND 1000000);`)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO schema_migrations VALUES(57,?)`, appliedAt); err != nil {
		return err
	}
	return tx.Commit()
}
