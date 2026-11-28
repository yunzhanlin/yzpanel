package core

import (
	"database/sql"
	"errors"
	"time"
)

// This exact, trigger-free table is also checked by the owner-held restore
// helper before pausing external delivery. Configuration is kept separately.
const NotificationMailStateDDL = `CREATE TABLE notification_mail_state(id INTEGER PRIMARY KEY CHECK(id=1),paused INTEGER NOT NULL CHECK(paused IN (0,1)))`

const notificationChannelsDDL = `CREATE TABLE notification_channels(id INTEGER PRIMARY KEY CHECK(id=1),in_app INTEGER NOT NULL CHECK(in_app IN (0,1)),email_enabled INTEGER NOT NULL CHECK(email_enabled IN (0,1)),alert_email TEXT NOT NULL CHECK(length(alert_email)<=254))`
const notificationDeliveriesDDL = `CREATE TABLE notification_deliveries(notification_id TEXT PRIMARY KEY REFERENCES notifications(id) ON DELETE CASCADE,state TEXT NOT NULL CHECK(state IN ('suppressed','attempting','accepted','failed','uncertain')),recipient TEXT NOT NULL CHECK(length(recipient)<=254),attempted_at INTEGER NOT NULL,finished_at INTEGER NOT NULL,code TEXT NOT NULL CHECK(length(code)<=64))`

func MigrateNotificationChannels(db *sql.DB, appliedAt string) error {
	if len(appliedAt) > 40 {
		return errors.New("invalid notification channel migration time")
	}
	if _, err := time.Parse(time.RFC3339, appliedAt); err != nil {
		return errors.New("invalid notification channel migration time")
	}
	var applied int
	if err := db.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=59`).Scan(&applied); err != nil {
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
	for _, q := range []string{notificationChannelsDDL, NotificationMailStateDDL, notificationDeliveriesDDL,
		`ALTER TABLE notifications ADD COLUMN in_app INTEGER NOT NULL DEFAULT 1 CHECK(in_app IN (0,1))`,
		`INSERT INTO notification_channels VALUES(1,1,0,'')`,
		`INSERT INTO notification_mail_state VALUES(1,0)`,
		`CREATE INDEX notification_deliveries_attempts ON notification_deliveries(attempted_at)`} {
		if _, err = tx.Exec(q); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`INSERT INTO schema_migrations VALUES(59,?)`, appliedAt); err != nil {
		return err
	}
	return tx.Commit()
}
