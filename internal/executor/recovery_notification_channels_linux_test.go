//go:build linux

package executor

import (
	"bytes"
	"context"
	"database/sql"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func notificationChannelsFixture(t *testing.T, version int) ([]byte, string) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "source.db")
	s, err := core.OpenStore(p)
	if err != nil {
		t.Fatal(err)
	}
	restoreRecoveryScheduleV60Fixture(t, s.DB)
	if _, err = s.DB.Exec(`UPDATE notification_settings SET revision=9,retention_days=31,login_notifications=1,abnormal_alerts=0`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`DROP TABLE security_ssh_requests;DELETE FROM schema_migrations WHERE version=60`); err != nil {
		t.Fatal(err)
	}
	if version == 58 {
		if _, err = s.DB.Exec(`DROP TABLE notification_deliveries;DROP TABLE notification_mail_state;DROP TABLE notification_channels;ALTER TABLE notifications DROP COLUMN in_app;DELETE FROM schema_migrations WHERE version=59`); err != nil {
			t.Fatal(err)
		}
	} else {
		if _, err = s.DB.Exec(`UPDATE notification_channels SET in_app=0,email_enabled=1,alert_email='alerts@example.test'`); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(p)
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
	if version == 58 {
		if err = core.MigrateNotificationChannels(live, time.Now().UTC().Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	if err = live.Close(); err != nil {
		t.Fatal(err)
	}
	return source, livePath
}

func TestRecoveryCoreNotificationChannelMigrationAndOperationalPause(t *testing.T) {
	for _, version := range []int{58, 59} {
		t.Run(map[int]string{58: "58-to-59", 59: "59-to-59"}[version], func(t *testing.T) {
			source, path := notificationChannelsFixture(t, version)
			original := bytes.Clone(source)
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = db.Exec(`UPDATE notification_mail_state SET paused=1;INSERT INTO notifications(id,kind,title,message,severity,source,source_id,created_at)VALUES('operational-event','login','panel login','private detail','info','test','event',1);INSERT INTO notification_deliveries VALUES('operational-event','uncertain','alerts@example.test',1,1,'process_interrupted')`); err != nil {
				t.Fatal(err)
			}
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
			live, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err = verifyRecoveryCoreDatabase(context.Background(), source, live); err != nil {
					t.Fatal("known migration or operational delivery state rejected", err)
				}
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(live, after) || !bytes.Equal(source, original) {
				t.Fatal("comparison mutated inputs", err)
			}
		})
	}
}

func TestRecoveryCoreNotificationChannelsRejectConfigAndSchemaDrift(t *testing.T) {
	for _, tc := range []struct{ name, q string }{
		{"in-app-default-changed", `UPDATE notification_channels SET in_app=0`},
		{"email-enabled", `UPDATE notification_channels SET email_enabled=1`},
		{"recipient-changed", `UPDATE notification_channels SET alert_email='other@example.test'`},
		{"extra-channel-column", `ALTER TABLE notification_channels ADD COLUMN extra INTEGER`},
		{"extra-delivery-column", `ALTER TABLE notification_deliveries ADD COLUMN extra INTEGER`},
		{"extra-notification-column", `ALTER TABLE notifications ADD COLUMN extra INTEGER`},
		{"mail-state-shape-changed", `ALTER TABLE notification_mail_state ADD COLUMN extra INTEGER`},
		{"invalid-channel-time", `UPDATE schema_migrations SET applied_at='invalid' WHERE version=59`},
		{"backwards-channel-time", `UPDATE schema_migrations SET applied_at='2000-01-01T00:00:00Z' WHERE version=59`},
		{"future-channel-time", `UPDATE schema_migrations SET applied_at=strftime('%Y-%m-%dT%H:%M:%SZ','now','+1 hour') WHERE version=59`},
		{"unknown-migration", `INSERT INTO schema_migrations VALUES(63,strftime('%Y-%m-%dT%H:%M:%SZ','now'))`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, path := notificationChannelsFixture(t, 58)
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = db.Exec(tc.q); err != nil {
				t.Fatal(err)
			}
			db.Close()
			live, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = verifyRecoveryCoreDatabase(context.Background(), source, live); err == nil {
				t.Fatal("unrelated channel drift accepted")
			}
		})
	}
}

func TestRecoveryAuthenticationPausesMailAndCompletedCheckAllowsOperationalResume(t *testing.T) {
	target, work, _ := coreTransactionFixture(t)
	p := filepath.Join(t.TempDir(), "source.db")
	s, err := core.OpenStore(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`UPDATE notification_channels SET email_enabled=1,alert_email='alerts@example.test';INSERT INTO users(id,username,password_hash,created_at)VALUES('original','original-admin',X'1234','2026-10-01T00:00:00Z');INSERT INTO sessions(token_hash,user_id,csrf,expires_at)VALUES('original-session','original','csrf',2000000000)`); err != nil {
		t.Fatal(err)
	}
	if err = s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	v := coreTransactionInputs()
	v.files["var/lib/panel/panel.db"] = raw
	if _, err = transactRecoveryCore(v, target, work, 0, 0, false, nil); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = revokeRecoverySessionsWithCommand(ctx, v, target, 0, 0, func() *exec.Cmd {
		return exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRecoverySessionRevokerProcessHelper$", "--", "owned-session-revoker")
	}); err != nil {
		t.Fatal(err)
	}
	live, err := core.OpenStore(filepath.Join(target, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := live.NotificationSettings()
	if err != nil || !policy.EmailPaused || !policy.EmailEnabled || policy.AlertEmail != "alerts@example.test" {
		t.Fatal("restore did not pause mail or rewrote recipient intent", policy, err)
	}
	// Equivalent operational-state change after an authorized resume. The normal
	// HTTP resume and its backlog suppression are tested in Core separately.
	if _, err = live.DB.Exec(`UPDATE notification_mail_state SET paused=0`); err != nil {
		t.Fatal(err)
	}
	live.DB.Close()
	if err = verifyRecoverySessions(ctx, v, target, 0); err != nil {
		t.Fatal(err)
	}
	if err = verifyRecoveryCoreCompletedAt(ctx, v, target, work, 0, 0); err != nil {
		t.Fatal("completed verification would overwrite a resumed delivery state", err)
	}
	unchanged, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(raw, unchanged) {
		t.Fatal("authenticated source was modified", err)
	}
}
