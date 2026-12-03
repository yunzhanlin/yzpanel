//go:build linux

package executor

import (
	"database/sql"
	"testing"
)

// This immutable pre-62 fixture preserves old rowids/children and removes the
// monthly constraint, so older migration tests cannot accidentally use schema62.
func restoreRecoveryScheduleV60Fixture(t *testing.T, db *sql.DB) {
	t.Helper()
	restoreRecoveryBefore64Fixture(t, db)
	var monthly int
	if err := db.QueryRow("SELECT count(*) FROM schedules WHERE schedule_type='monthly'").Scan(&monthly); err != nil || monthly != 0 {
		t.Fatal("historical fixture has monthly records", err)
	}
	for _, q := range []string{
		"PRAGMA foreign_keys=OFF", "BEGIN",
		"ALTER TABLE mysql_backups DROP COLUMN provenance_json", "DELETE FROM schema_migrations WHERE version=63",
		`CREATE TABLE fixture_legacy_schedules(
 id TEXT PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('database_backup','site_backup','log_cleanup','admin_script')),target_id TEXT NOT NULL,
 schedule_type TEXT NOT NULL CHECK(schedule_type IN ('hourly','daily','weekly')),timezone TEXT NOT NULL,minute INTEGER NOT NULL CHECK(minute BETWEEN 0 AND 59),hour INTEGER NOT NULL CHECK(hour BETWEEN 0 AND 23),weekday INTEGER NOT NULL CHECK(weekday BETWEEN 0 AND 6),
 retention_count INTEGER NOT NULL CHECK(retention_count BETWEEN 1 AND 100),enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),revision INTEGER NOT NULL CHECK(revision>0),next_run_at INTEGER NOT NULL,last_run_at INTEGER NOT NULL DEFAULT 0,deleted_at INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL,updated_at TEXT NOT NULL)`,
		"INSERT INTO fixture_legacy_schedules(rowid,id,name,kind,target_id,schedule_type,timezone,minute,hour,weekday,retention_count,enabled,revision,next_run_at,last_run_at,deleted_at,created_at,updated_at) SELECT rowid,id,name,kind,target_id,schedule_type,timezone,minute,hour,weekday,retention_count,enabled,revision,next_run_at,last_run_at,deleted_at,created_at,updated_at FROM schedules",
		"DROP TABLE schedules", "ALTER TABLE fixture_legacy_schedules RENAME TO schedules",
		"CREATE UNIQUE INDEX active_schedule_name ON schedules(name) WHERE deleted_at=0",
		"CREATE INDEX schedules_due ON schedules(enabled,next_run_at) WHERE deleted_at=0",
		"DELETE FROM schema_migrations WHERE version=62",
		"DROP INDEX schedule_run_stats_completed", "DROP INDEX schedule_run_stats_started", "DELETE FROM schema_migrations WHERE version=61",
		"COMMIT", "PRAGMA foreign_keys=ON",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

// Downgrade only a fresh empty fixture, never an original operational database.
func restoreRecoveryBefore64Fixture(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, table := range []string{"acme_external_bindings", "schedule_run_contexts", "mysql_restore_recovery_requests", "mysql_restore_no_work", "mysql_restore_cleanup"} {
		var count int
		if err := db.QueryRow("SELECT count(*) FROM " + table).Scan(&count); err != nil || count != 0 {
			t.Fatal("fixture has original task authority", table, count, err)
		}
	}
	for _, statement := range []string{
		"PRAGMA foreign_keys=OFF", "BEGIN",
		"DROP TABLE acme_external_bindings", "DELETE FROM schema_migrations WHERE version=68",
		"DROP TABLE schedule_run_contexts", "ALTER TABLE schedule_runs DROP COLUMN context_format", "DELETE FROM schema_migrations WHERE version=67",
		"DROP TABLE mysql_restore_recovery_requests", "DELETE FROM schema_migrations WHERE version=66",
		"DROP TABLE mysql_restore_no_work", "DELETE FROM schema_migrations WHERE version=65",
		"DROP TABLE mysql_restore_cleanup", "DROP INDEX one_active_mysql_job", "CREATE UNIQUE INDEX one_active_mysql_job ON mysql_jobs(target_id) WHERE state IN ('queued','running')", "DELETE FROM schema_migrations WHERE version=64",
		"COMMIT", "PRAGMA foreign_keys=ON",
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
}
