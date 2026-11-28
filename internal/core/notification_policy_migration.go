package core

import (
	"database/sql"
	"errors"
	"time"
)

// MigrateNotificationPolicy is also used on private recovery comparisons. It
// preserves every existing policy value and does not backfill login events.
func MigrateNotificationPolicy(db *sql.DB, appliedAt string) error {
	if len(appliedAt) > 40 {
		return errors.New("invalid notification migration time")
	}
	if _, err := time.Parse(time.RFC3339, appliedAt); err != nil {
		return errors.New("invalid notification migration time")
	}
	var applied int
	if err := db.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=58`).Scan(&applied); err != nil {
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
	if _, err = tx.Exec(`ALTER TABLE notification_settings ADD COLUMN login_notifications INTEGER NOT NULL DEFAULT 0 CHECK(login_notifications IN (0,1));
ALTER TABLE notification_settings ADD COLUMN abnormal_alerts INTEGER NOT NULL DEFAULT 1 CHECK(abnormal_alerts IN (0,1));`); err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO schema_migrations VALUES(58,?)`, appliedAt); err != nil {
		return err
	}
	return tx.Commit()
}
