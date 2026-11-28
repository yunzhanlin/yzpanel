package core

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"time"
)

// Retained exactly so a populated pre-62 table is recognized before rebuilding.
const scheduleTableV61DDL = `CREATE TABLE schedules(
 id TEXT PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('database_backup','site_backup','log_cleanup','admin_script')),target_id TEXT NOT NULL,
 schedule_type TEXT NOT NULL CHECK(schedule_type IN ('hourly','daily','weekly')),timezone TEXT NOT NULL,minute INTEGER NOT NULL CHECK(minute BETWEEN 0 AND 59),hour INTEGER NOT NULL CHECK(hour BETWEEN 0 AND 23),weekday INTEGER NOT NULL CHECK(weekday BETWEEN 0 AND 6),
 retention_count INTEGER NOT NULL CHECK(retention_count BETWEEN 1 AND 100),enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),revision INTEGER NOT NULL CHECK(revision>0),next_run_at INTEGER NOT NULL,last_run_at INTEGER NOT NULL DEFAULT 0,deleted_at INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL,updated_at TEXT NOT NULL)`

const scheduleTableV62DDL = `CREATE TABLE schedules(
 id TEXT PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('database_backup','site_backup','log_cleanup','admin_script')),target_id TEXT NOT NULL,
 schedule_type TEXT NOT NULL CHECK(schedule_type IN ('hourly','daily','weekly','monthly')),timezone TEXT NOT NULL,minute INTEGER NOT NULL CHECK(minute BETWEEN 0 AND 59),hour INTEGER NOT NULL CHECK(hour BETWEEN 0 AND 23),weekday INTEGER NOT NULL CHECK(weekday BETWEEN 0 AND 6),
 retention_count INTEGER NOT NULL CHECK(retention_count BETWEEN 1 AND 100),enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),revision INTEGER NOT NULL CHECK(revision>0),next_run_at INTEGER NOT NULL,last_run_at INTEGER NOT NULL DEFAULT 0,deleted_at INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,day_of_month INTEGER NOT NULL DEFAULT 0 CHECK(day_of_month BETWEEN 0 AND 31),CHECK((schedule_type='monthly' AND day_of_month BETWEEN 1 AND 31) OR (schedule_type!='monthly' AND day_of_month=0)))`

const scheduleV61Columns = "id,name,kind,target_id,schedule_type,timezone,minute,hour,weekday,retention_count,enabled,revision,next_run_at,last_run_at,deleted_at,created_at,updated_at"

var scheduleIndexes = []string{
	"CREATE UNIQUE INDEX active_schedule_name ON schedules(name) WHERE deleted_at=0",
	"CREATE INDEX schedules_due ON schedules(enabled,next_run_at) WHERE deleted_at=0",
}

func canonicalScheduleTableDDL(v string) string {
	return strings.Replace(strings.TrimSpace(v), `CREATE TABLE "schedules"(`, "CREATE TABLE schedules(", 1)
}

// MigrateMonthlySchedules uses SQLite's create/copy/drop/rename transaction,
// not writable_schema or renaming the referenced parent out from under its FKs.
// The one leased connection restores its original FK policy even on failure.
func MigrateMonthlySchedules(db *sql.DB, appliedAt string) (err error) {
	if _, err = time.Parse(time.RFC3339, appliedAt); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var applied, prior, foreignKeys int
	if err = conn.QueryRowContext(ctx, "SELECT count(*) FROM schema_migrations WHERE version=62").Scan(&applied); err != nil {
		return err
	}
	if applied != 0 {
		return nil
	}
	if err = conn.QueryRowContext(ctx, "SELECT count(*) FROM schema_migrations WHERE version=61").Scan(&prior); err != nil {
		return err
	}
	if prior != 1 {
		return errors.New("monthly schedule migration requires schema61")
	}
	if err = conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		return err
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		setting := "OFF"
		if foreignKeys != 0 {
			setting = "ON"
		}
		_, restoreErr := conn.ExecContext(cleanup, "PRAGMA foreign_keys="+setting)
		var actual int
		if restoreErr == nil {
			restoreErr = conn.QueryRowContext(cleanup, "PRAGMA foreign_keys").Scan(&actual)
		}
		if restoreErr == nil && actual != foreignKeys {
			restoreErr = errors.New("monthly migration FK policy restore mismatch")
		}
		if restoreErr != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		err = errors.Join(err, restoreErr)
	}()
	if _, err = conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var ddl string
	if err = tx.QueryRowContext(ctx, "SELECT sql FROM sqlite_master WHERE type='table' AND name='schedules'").Scan(&ddl); err != nil {
		return err
	}
	if canonicalScheduleTableDDL(ddl) != scheduleTableV61DDL {
		return errors.New("unrecognized schedules schema; original table preserved")
	}
	// Do not silently remove caller-added objects when replacing the parent.
	var unexpected int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='view' OR (type='trigger' AND tbl_name='schedules') OR (tbl_name='schedules' AND type='index' AND sql IS NOT NULL AND name NOT IN ('active_schedule_name','schedules_due'))`).Scan(&unexpected); err != nil {
		return err
	}
	if unexpected != 0 {
		return errors.New("custom schedule index, trigger or view requires review before migration")
	}
	for _, statement := range scheduleIndexes {
		name := strings.Fields(statement)[2]
		if strings.HasPrefix(statement, "CREATE UNIQUE") {
			name = strings.Fields(statement)[3]
		}
		if err = tx.QueryRowContext(ctx, "SELECT sql FROM sqlite_master WHERE type='index' AND name=?", name).Scan(&ddl); err != nil {
			return err
		}
		if ddl != statement {
			return errors.New("unrecognized schedule index; original table preserved")
		}
	}
	candidateDDL := strings.Replace(scheduleTableV62DDL, "CREATE TABLE schedules(", "CREATE TABLE schedules_monthly_m62(", 1)
	for _, statement := range []string{
		candidateDDL,
		"INSERT INTO schedules_monthly_m62(rowid," + scheduleV61Columns + ",day_of_month) SELECT rowid," + scheduleV61Columns + ",0 FROM schedules",
		"DROP TABLE schedules",
		"ALTER TABLE schedules_monthly_m62 RENAME TO schedules",
		scheduleIndexes[0], scheduleIndexes[1],
	} {
		if _, err = tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	invalid := rows.Next()
	err = errors.Join(rows.Err(), rows.Close())
	if err != nil {
		return err
	}
	if invalid {
		return errors.New("monthly schedule migration foreign-key check failed")
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO schema_migrations VALUES(62,?)", appliedAt); err != nil {
		return err
	}
	return tx.Commit()
}
