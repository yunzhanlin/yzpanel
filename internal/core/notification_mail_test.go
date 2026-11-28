package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func configureNotificationMail(t *testing.T, s *Store, inApp bool) NotificationSettings {
	t.Helper()
	_, err := s.saveSMTPSettings(smtpSettingsInput{SMTPSettings: SMTPSettings{Host: "127.0.0.1", Port: 2465, Mode: "tls", From: "sender@example.test", Enabled: true}}, "test-admin")
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.NotificationSettings()
	if err != nil {
		t.Fatal(err)
	}
	v.LoginNotifications = true
	v.InApp = inApp
	v.EmailEnabled = true
	v.AlertEmail = "alerts@example.test"
	v, err = s.SaveNotificationSettings(v, v.Revision)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func addMailLogin(t *testing.T, s *Store) string {
	t.Helper()
	if err := s.RecordLoginEvent("panel-user", "192.0.2.18", "success"); err != nil {
		t.Fatal(err)
	}
	if err := s.syncNotifications(); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := s.DB.QueryRow(`SELECT id FROM notifications WHERE kind='login' ORDER BY rowid DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestNotificationMailChannelsMigrationAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restoreScheduleV61Fixture(t, s.DB)
	// Recreate the pre-channel schema, including removal of later index-only migrations.
	if _, err = s.DB.Exec(`UPDATE notification_settings SET revision=8,retention_days=21,login_notifications=1,abnormal_alerts=0;INSERT INTO notifications(id,kind,title,message,severity,source,source_id,created_at,read_at)VALUES('old-notification','login','old','old','info','test','old',1,1);DROP TABLE notification_deliveries;DROP TABLE notification_mail_state;DROP TABLE notification_channels;ALTER TABLE notifications DROP COLUMN in_app;DROP TABLE security_ssh_requests;DROP INDEX schedule_run_stats_completed;DROP INDEX schedule_run_stats_started;DROP TABLE mysql_restore_recovery_requests;DROP TABLE mysql_restore_no_work;DROP TABLE acme_external_bindings;DELETE FROM schema_migrations WHERE version>=59`); err != nil {
		t.Fatal(err)
	}
	if err = s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		s, err = OpenStore(path)
		if err != nil {
			t.Fatal(err)
		}
		v, err := s.NotificationSettings()
		if err != nil || v.Revision != 8 || v.RetentionDays != 21 || !v.LoginNotifications || v.AbnormalAlerts || !v.InApp || v.EmailEnabled || v.EmailPaused || v.AlertEmail != "" {
			t.Fatal("migration changed old policy or enabled external effects", v, err)
		}
		var inApp, read int
		if err = s.DB.QueryRow(`SELECT in_app,read_at FROM notifications WHERE id='old-notification'`).Scan(&inApp, &read); err != nil || inApp != 1 || read != 1 {
			t.Fatal("old visibility or read marker changed", inApp, read, err)
		}
		s.DB.Close()
	}
}

func TestNotificationMailOnlyChannelDoesNotExposeNewInAppEvents(t *testing.T) {
	s := testStore(t)
	v := configureNotificationMail(t, s, true)
	old := addMailLogin(t, s)
	v.InApp = false
	v, err := s.SaveNotificationSettings(v, v.Revision)
	if err != nil {
		t.Fatal(err)
	}
	hidden := addMailLogin(t, s)
	items, unread, err := s.Notifications(30)
	if err != nil || len(items) != 1 || items[0].ID != old || unread != 1 {
		t.Fatal("channel change rewrote old history or exposed hidden event", items, unread, err)
	}
	if err = s.ReadNotification(hidden); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("mail-only event exposed via read endpoint", err)
	}
	v.InApp = true
	if _, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	items, _, err = s.Notifications(30)
	if err != nil || len(items) != 1 {
		t.Fatal("enabling in-app replayed hidden events", items, err)
	}
	var calls int
	if err = s.deliverNextNotificationMail(context.Background(), func(context.Context, SMTPSettings, string, string, string, string) error { calls++; return nil }); err != nil || calls != 1 {
		t.Fatal("mail-only event was lost", calls, err)
	}
}

func TestNotificationMailEnableRecipientAndDisabledIntervalNeverReplay(t *testing.T) {
	s := testStore(t)
	v, err := s.NotificationSettings()
	if err != nil {
		t.Fatal(err)
	}
	v.LoginNotifications = true
	if v, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	addMailLogin(t, s)
	v = configureNotificationMail(t, s, true)
	calls := 0
	sender := func(context.Context, SMTPSettings, string, string, string, string) error { calls++; return nil }
	if err = s.deliverNextNotificationMail(context.Background(), sender); err != nil || calls != 0 {
		t.Fatal("enable sent historical event", calls, err)
	}
	addMailLogin(t, s)
	v.EmailEnabled = false
	if v, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	addMailLogin(t, s)
	v.EmailEnabled = true
	if v, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	if err = s.deliverNextNotificationMail(context.Background(), sender); err != nil || calls != 0 {
		t.Fatal("reenable sent disabled or pre-disable backlog", calls, err)
	}
	addMailLogin(t, s)
	v.AlertEmail = "new@example.test"
	if v, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	if err = s.deliverNextNotificationMail(context.Background(), sender); err != nil || calls != 0 {
		t.Fatal("new recipient received old backlog", calls, err)
	}
	newID := addMailLogin(t, s)
	if err = s.deliverNextNotificationMail(context.Background(), func(_ context.Context, _ SMTPSettings, _ string, r, _, _ string) error {
		if r != "new@example.test" {
			t.Error("wrong recipient", r)
		}
		calls++
		return nil
	}); err != nil || calls != 1 {
		t.Fatal(calls, err)
	}
	rows, err := s.NotificationDeliveries()
	if err != nil || len(rows) != 1 || rows[0].NotificationID != newID || rows[0].State != "accepted" {
		t.Fatal(rows, err)
	}
}

func TestNotificationMailDurableSingleAttemptPrivacyAndAudit(t *testing.T) {
	s := testStore(t)
	configureNotificationMail(t, s, false)
	id := addMailLogin(t, s)
	const secret = "RAW-SCRIPT-SECRET-and-session-token"
	if _, err := s.DB.Exec(`UPDATE notifications SET title=?,message=?,source_id=? WHERE id=?`, secret, secret, secret, id); err != nil {
		t.Fatal(err)
	}
	calls := 0
	sender := func(_ context.Context, _ SMTPSettings, _ string, r, subject, body string) error {
		calls++
		if r != "alerts@example.test" || !strings.Contains(body, id) || strings.Contains(subject+body, secret) {
			t.Error("mail contains raw content or wrong identity", r, subject, body)
		}
		var state string
		var requests int
		if err := s.DB.QueryRow(`SELECT state FROM notification_deliveries WHERE notification_id=?`, id).Scan(&state); err != nil || state != "attempting" {
			t.Error("no durable reservation", state, err)
		}
		if err := s.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='notification.mail.request' AND target=?`, id).Scan(&requests); err != nil || requests != 1 {
			t.Error("request was not audited before sending", requests, err)
		}
		return nil
	}
	for range 2 {
		if err := s.deliverNextNotificationMail(context.Background(), sender); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := s.NotificationDeliveries()
	if err != nil || calls != 1 || len(rows) != 1 || rows[0].State != "accepted" {
		t.Fatal(calls, rows, err)
	}
	if err = s.recoverNotificationMailAttempts(); err != nil {
		t.Fatal(err)
	}
	if err = s.deliverNextNotificationMail(context.Background(), sender); err != nil || calls != 1 {
		t.Fatal("restart recovery replayed accepted event", calls, err)
	}
}

func TestNotificationMailFailedAndUncertainNeverReplayOrPersistProviderError(t *testing.T) {
	for _, uncertain := range []bool{false, true} {
		t.Run(map[bool]string{false: "failed", true: "uncertain"}[uncertain], func(t *testing.T) {
			s := testStore(t)
			configureNotificationMail(t, s, true)
			addMailLogin(t, s)
			calls := 0
			provider := errors.New("provider echoed PRIVATE-PASSWORD")
			sender := func(context.Context, SMTPSettings, string, string, string, string) error {
				calls++
				if uncertain {
					return &smtpDeliveryUncertainError{Err: provider}
				}
				return provider
			}
			for range 2 {
				if err := s.deliverNextNotificationMail(context.Background(), sender); err != nil {
					t.Fatal(err)
				}
			}
			rows, err := s.NotificationDeliveries()
			raw, _ := json.Marshal(rows)
			if err != nil || calls != 1 || len(rows) != 1 || rows[0].State != map[bool]string{false: "failed", true: "uncertain"}[uncertain] || strings.Contains(string(raw), "PRIVATE-PASSWORD") {
				t.Fatal(calls, rows, err)
			}
		})
	}
}

func TestNotificationMailRequestAuditFailurePreventsSMTP(t *testing.T) {
	s := testStore(t)
	configureNotificationMail(t, s, true)
	addMailLogin(t, s)
	if _, err := s.DB.Exec(`CREATE TRIGGER reject_mail_request BEFORE INSERT ON audit_logs WHEN NEW.action='notification.mail.request' BEGIN SELECT RAISE(ABORT,'audit unavailable');END`); err != nil {
		t.Fatal(err)
	}
	calls := 0
	err := s.deliverNextNotificationMail(context.Background(), func(context.Context, SMTPSettings, string, string, string, string) error { calls++; return nil })
	rows, readErr := s.NotificationDeliveries()
	if err == nil || calls != 0 || readErr != nil || len(rows) != 0 {
		t.Fatal("mail escaped failed request transaction", calls, rows, err, readErr)
	}
}

func TestNotificationMailResultAuditFailureRemainsUnconfirmedWithoutReplay(t *testing.T) {
	s := testStore(t)
	configureNotificationMail(t, s, true)
	addMailLogin(t, s)
	if _, err := s.DB.Exec(`CREATE TRIGGER reject_mail_result BEFORE INSERT ON audit_logs WHEN NEW.action='notification.mail.result' BEGIN SELECT RAISE(ABORT,'audit unavailable');END`); err != nil {
		t.Fatal(err)
	}
	calls := 0
	sender := func(context.Context, SMTPSettings, string, string, string, string) error { calls++; return nil }
	if err := s.deliverNextNotificationMail(context.Background(), sender); err == nil {
		t.Fatal("result audit error hidden")
	}
	if err := s.deliverNextNotificationMail(context.Background(), sender); err != nil || calls != 1 {
		t.Fatal("uncertain result replayed", calls, err)
	}
	if err := s.recoverNotificationMailAttempts(); err != nil {
		t.Fatal(err)
	}
	rows, err := s.NotificationDeliveries()
	if err != nil || len(rows) != 1 || rows[0].State != "uncertain" || rows[0].Code != "process_interrupted" {
		t.Fatal(rows, err)
	}
	if err = s.deliverNextNotificationMail(context.Background(), sender); err != nil || calls != 1 {
		t.Fatal(calls, err)
	}
}

func TestNotificationMailNetworkDoesNotBlockPolicyOrPermitConcurrentSend(t *testing.T) {
	s := testStore(t)
	v := configureNotificationMail(t, s, true)
	addMailLogin(t, s)
	addMailLogin(t, s)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var calls atomic.Int32
	go func() {
		done <- s.deliverNextNotificationMail(context.Background(), func(context.Context, SMTPSettings, string, string, string, string) error {
			calls.Add(1)
			close(entered)
			<-release
			return nil
		})
	}()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("sender did not exit")
		}
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("sender never started")
	}
	if err := s.deliverNextNotificationMail(context.Background(), func(context.Context, SMTPSettings, string, string, string, string) error { calls.Add(1); return nil }); err != nil || calls.Load() != 1 {
		t.Fatal("concurrent send ran", calls.Load(), err)
	}
	v.EmailEnabled = false
	saved := make(chan error, 1)
	go func() { _, err := s.SaveNotificationSettings(v, v.Revision); saved <- err }()
	select {
	case err := <-saved:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("network call held notification policy lock")
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		done <- nil
	case <-time.After(3 * time.Second):
		t.Fatal("sender stuck")
	}
}

func TestNotificationMailHourlyAttemptsBounded(t *testing.T) {
	s := testStore(t)
	configureNotificationMail(t, s, true)
	for range 21 {
		addMailLogin(t, s)
	}
	calls := 0
	sender := func(context.Context, SMTPSettings, string, string, string, string) error { calls++; return nil }
	for range 22 {
		if err := s.deliverNextNotificationMail(context.Background(), sender); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 20 {
		t.Fatal("outbound attempts exceeded bounded hourly policy", calls)
	}
	var count int
	if err := s.DB.QueryRow(`SELECT count(*) FROM notification_deliveries WHERE state='accepted'`).Scan(&count); err != nil || count != 20 {
		t.Fatal(count, err)
	}
}

func TestNotificationMailResumeIsExplicitExcludesBacklogAndPreservesOldClients(t *testing.T) {
	f := newRebootHTTPFixture(t)
	v := configureNotificationMail(t, f.s, true)
	addMailLogin(t, f.s)
	if _, err := f.s.DB.Exec(`UPDATE notification_mail_state SET paused=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	legacy := map[string]any{"schedule_failures": v.ScheduleFailures, "remote_failures": v.RemoteFailures, "monitor_alerts": v.MonitorAlerts, "retention_days": v.RetentionDays, "revision": v.Revision, "email_paused": false}
	w := f.request("PUT", "/api/notification-settings", legacy, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || !v.EmailEnabled || !v.EmailPaused || !v.InApp {
		t.Fatal("old client changed channels or resumed mail", v, err)
	}
	oldRevision := v.Revision
	w = f.request("POST", "/api/notification-mail/resume", map[string]any{"revision": oldRevision - 1}, "")
	if w.Code != 409 {
		t.Fatal("stale resume allowed", w.Code)
	}
	w = f.request("POST", "/api/notification-mail/resume", map[string]any{"revision": oldRevision}, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || v.EmailPaused || v.Revision != oldRevision {
		t.Fatal(v, err)
	}
	calls := 0
	sender := func(context.Context, SMTPSettings, string, string, string, string) error { calls++; return nil }
	if err := f.s.deliverNextNotificationMail(context.Background(), sender); err != nil || calls != 0 {
		t.Fatal("resume replayed snapshot backlog", calls, err)
	}
	addMailLogin(t, f.s)
	w = f.request("POST", "/api/notification-mail/resume", map[string]any{"revision": oldRevision}, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err := f.s.deliverNextNotificationMail(context.Background(), sender); err != nil || calls != 1 {
		t.Fatal("post-resume mail lost", calls, err)
	}
	if w = f.request("GET", "/api/notification-mail", nil, ""); w.Code != 200 || strings.Contains(w.Body.String(), "password") {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestNotificationMailRequiresValidRecipientAndReadySMTP(t *testing.T) {
	s := testStore(t)
	v, err := s.NotificationSettings()
	if err != nil {
		t.Fatal(err)
	}
	v.EmailEnabled = true
	v.AlertEmail = "alerts@example.test"
	if _, err = s.SaveNotificationSettings(v, v.Revision); !errors.Is(err, errNotificationSMTPNotReady) {
		t.Fatal("mail enabled with no SMTP", err)
	}
	configureNotificationMail(t, s, true)
	v, err = s.NotificationSettings()
	if err != nil {
		t.Fatal(err)
	}
	v.AlertEmail = "alerts@example.test\r\nBcc: other@example.test"
	if _, err = s.SaveNotificationSettings(v, v.Revision); !errors.Is(err, errNotificationMailRecipient) {
		t.Fatal("header injection accepted", err)
	}
}
