package core

import (
	"database/sql"
	"fmt"
	"time"
)

func validMonitorAccounting(v MonitorSnapshot) bool {
	if v.CPUIdle > v.CPUTotal || (v.CPUUserTicks == nil) != (v.CPUSystemTicks == nil) || v.TCPConnections != nil && (*v.TCPConnections < 0 || *v.TCPConnections > 2000000) {
		return false
	}
	if v.CPUUserTicks != nil {
		busy := v.CPUTotal - v.CPUIdle
		if *v.CPUUserTicks > busy || *v.CPUSystemTicks > busy-*v.CPUUserTicks {
			return false
		}
	}
	return true
}

// Nullable columns preserve pre-upgrade samples as unknown. Neither CPU
// components nor historical TCP counts can be reconstructed from percentages.
func (s *Store) migrateMonitorAccounting() error {
	return MigrateMonitorAccounting(s.DB, Now())
}

// MigrateMonitorAccounting performs the known additive migration. Recovery can
// apply this same code to its isolated in-memory source copy, using the actual
// recorded migration time, without weakening comparisons of stable settings.
func MigrateMonitorAccounting(db *sql.DB, appliedAt string) error {
	if len(appliedAt) > 40 {
		return fmt.Errorf("invalid monitoring migration time")
	}
	if _, err := time.Parse(time.RFC3339, appliedAt); err != nil {
		return fmt.Errorf("invalid monitoring migration time")
	}
	var applied int
	if err := db.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=56`).Scan(&applied); err != nil {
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
	_, err = tx.Exec(`ALTER TABLE monitor_samples ADD COLUMN cpu_user_ticks INTEGER CHECK(cpu_user_ticks>=0);
 ALTER TABLE monitor_samples ADD COLUMN cpu_system_ticks INTEGER CHECK(cpu_system_ticks>=0);
 ALTER TABLE monitor_samples ADD COLUMN cpu_user_percent REAL CHECK(cpu_user_percent BETWEEN 0 AND 100);
 ALTER TABLE monitor_samples ADD COLUMN cpu_system_percent REAL CHECK(cpu_system_percent BETWEEN 0 AND 100);
 ALTER TABLE monitor_samples ADD COLUMN tcp_connections INTEGER CHECK(tcp_connections BETWEEN 0 AND 2000000);`)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO schema_migrations VALUES(56,?)`, appliedAt); err != nil {
		return err
	}
	return tx.Commit()
}
