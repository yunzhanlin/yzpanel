//go:build linux

package executor

import (
	"bytes"
	"context"
	"database/sql"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func notificationSchemaFixture(t *testing.T) ([]byte, string) {
	t.Helper()
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "source.db")
	s, err := core.OpenStore(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	restoreRecoveryScheduleV60Fixture(t, s.DB)
	if _, err = s.DB.Exec(`UPDATE notification_settings SET schedule_failures=0,remote_failures=1,monitor_alerts=0,retention_days=31,revision=9,updated_at='2026-10-01T00:00:00Z';ALTER TABLE notification_settings DROP COLUMN abnormal_alerts;ALTER TABLE notification_settings DROP COLUMN login_notifications;DROP TABLE security_ssh_requests;DELETE FROM schema_migrations WHERE version>=58;DROP TABLE notification_deliveries;DROP TABLE notification_mail_state;DROP TABLE notification_channels;ALTER TABLE notifications DROP COLUMN in_app;INSERT INTO login_events(username,ip,result,created_at)VALUES('old-admin','192.0.2.8','success','2026-10-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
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
	if err = core.MigrateNotificationPolicy(live, time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if err = live.Close(); err != nil {
		t.Fatal(err)
	}
	return source, livePath
}

func TestRecoveryCoreKnownNotificationMigrationPreservesSourceAndLive(t *testing.T) {
	source, path := notificationSchemaFixture(t)
	before := bytes.Clone(source)
	live, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = verifyRecoveryCoreDatabase(context.Background(), source, live); err != nil {
			t.Fatal("known 57 -> 58 rejected", err)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(source, before) || !bytes.Equal(live, after) {
		t.Fatal("read-only comparison mutated real inputs", err)
	}
}

func TestRecoveryCoreNotificationMigrationRejectsPolicyAndSchemaDrift(t *testing.T) {
	for _, tc := range []struct{ name, query string }{
		{"login-enabled", `UPDATE notification_settings SET login_notifications=1`},
		{"alerts-disabled", `UPDATE notification_settings SET abnormal_alerts=0`},
		{"old-setting-changed", `UPDATE notification_settings SET retention_days=100`},
		{"notification-extra-column", `ALTER TABLE notification_settings ADD COLUMN foreign_setting INTEGER`},
		{"new-column-missing", `ALTER TABLE notification_settings DROP COLUMN login_notifications`},
		{"notification-date-invalid", `UPDATE schema_migrations SET applied_at='invalid' WHERE version=58`},
		{"notification-date-backwards", `UPDATE schema_migrations SET applied_at='2000-01-01T00:00:00Z' WHERE version=58`},
		{"notification-date-future", `UPDATE schema_migrations SET applied_at=strftime('%Y-%m-%dT%H:%M:%SZ','now','+1 hour') WHERE version=58`},
		{"unknown-migration", `INSERT INTO schema_migrations VALUES(63,strftime('%Y-%m-%dT%H:%M:%SZ','now'))`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, path := notificationSchemaFixture(t)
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
				t.Fatal("unrelated drift accepted")
			}
		})
	}
}
