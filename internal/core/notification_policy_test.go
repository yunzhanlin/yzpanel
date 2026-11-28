package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestNotificationPolicyMigrationPreservesOldValuesAndReopens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restoreScheduleV61Fixture(t, s.DB)
	// Recreate the pre-policy schema, not a later schema with only its receipt removed.
	if _, err = s.DB.Exec(`UPDATE notification_settings SET schedule_failures=0,remote_failures=1,monitor_alerts=0,retention_days=23,revision=8,updated_at='2025-01-02T03:04:05Z';ALTER TABLE notification_settings DROP COLUMN abnormal_alerts;ALTER TABLE notification_settings DROP COLUMN login_notifications;DROP TABLE security_ssh_requests;DROP INDEX schedule_run_stats_completed;DROP INDEX schedule_run_stats_started;DROP TABLE mysql_restore_recovery_requests;DROP TABLE mysql_restore_no_work;DROP TABLE acme_external_bindings;DELETE FROM schema_migrations WHERE version>=58;DROP TABLE notification_deliveries;DROP TABLE notification_mail_state;DROP TABLE notification_channels;ALTER TABLE notifications DROP COLUMN in_app;INSERT INTO login_events(username,ip,result,created_at) VALUES('old-admin','192.0.2.8','success','2025-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err = s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := s.NotificationSettings()
	if err != nil || want.LoginNotifications || !want.AbnormalAlerts || want.ScheduleFailures || !want.RemoteFailures || want.MonitorAlerts || want.RetentionDays != 23 || want.Revision != 8 || want.UpdatedAt != "2025-01-02T03:04:05Z" {
		t.Fatal(want, err)
	}
	items, _, err := s.Notifications(30)
	if err != nil || len(items) != 0 {
		t.Fatal("migration backfilled old logins", items, err)
	}
	var applied string
	if err = s.DB.QueryRow(`SELECT applied_at FROM schema_migrations WHERE version=58`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if err = MigrateNotificationPolicy(s.DB, time.Now().Add(time.Second).UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	var again string
	if err = s.DB.QueryRow(`SELECT applied_at FROM schema_migrations WHERE version=58`).Scan(&again); err != nil || again != applied {
		t.Fatal("migration replay changed receipt", again, applied, err)
	}
	s.DB.Close()
	s, err = OpenStore(path)
	if err != nil {
		t.Fatal("reopening an extended table broke legacy INSERT", err)
	}
	defer s.DB.Close()
	got, err := s.NotificationSettings()
	if err != nil || got != want {
		t.Fatal(got, want, err)
	}
}

func TestLoginNotificationPolicyNeverReplaysDisabledLogins(t *testing.T) {
	s := testStore(t)
	if err := s.RecordLoginEvent("old-admin", "192.0.2.8", "success"); err != nil {
		t.Fatal(err)
	}
	v, err := s.NotificationSettings()
	if err != nil {
		t.Fatal(err)
	}
	v.LoginNotifications = true
	if v, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordLoginEvent("admin", "192.0.2.8", "denied"); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordLoginEvent("admin", "192.0.2.8", "rate_limited"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = s.RecordLoginEvent("admin", "192.0.2.8", "success"); err != nil {
			t.Fatal(err)
		}
	}
	items, unread, err := s.Notifications(30)
	if err != nil || len(items) != 2 || unread != 2 || items[0].SourceID == items[1].SourceID {
		t.Fatal(items, unread, err)
	}
	for _, item := range items {
		if item.Kind != "login" || item.Title != "面板登录" || item.Source != "login_event" || item.Severity != "info" || !strings.Contains(item.Message, "192.0.2.8") || strings.Contains(item.Message, "old-admin") {
			t.Fatal(item)
		}
	}
	if err = s.ReadNotification(items[0].ID); err != nil {
		t.Fatal(err)
	}
	v.LoginNotifications = false
	if v, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordLoginEvent("disabled-admin", "192.0.2.9", "success"); err != nil {
		t.Fatal(err)
	}
	v.LoginNotifications = true
	if v, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	items, unread, err = s.Notifications(30)
	if err != nil || len(items) != 2 || unread != 1 {
		t.Fatal("policy reset replayed disabled interval or read event", items, unread, err)
	}
	if err = s.RecordLoginEvent("new-admin", "192.0.2.10", "success"); err != nil {
		t.Fatal(err)
	}
	items, unread, err = s.Notifications(30)
	if err != nil || len(items) != 3 || unread != 2 {
		t.Fatal(items, unread, err)
	}
	var events int
	if err = s.DB.QueryRow(`SELECT count(*) FROM login_events`).Scan(&events); err != nil || events != 7 {
		t.Fatal("policy changed security login history", events, err)
	}
}

func TestAbnormalMasterPreservesCategoriesAndExcludesDisabledEvents(t *testing.T) {
	s := testStore(t)
	v, err := s.NotificationSettings()
	if err != nil {
		t.Fatal(err)
	}
	v.AbnormalAlerts = false
	if v, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	if !v.ScheduleFailures || !v.RemoteFailures || !v.MonitorAlerts {
		t.Fatal("master reset child choices", v)
	}
	insert := func() {
		t.Helper()
		now := time.Now().Unix()
		if _, err = s.DB.Exec(`UPDATE monitor_alerts SET state='resolved',resolved_at=? WHERE metric='cpu' AND state='active'`, now); err != nil {
			t.Fatal(err)
		}
		if _, err = s.DB.Exec(`INSERT INTO monitor_alerts(id,metric,state,started_at,last_observed_at,peak,threshold)VALUES(?,'cpu','active',?,?,91,80)`, ID(), now, now); err != nil {
			t.Fatal(err)
		}
	}
	insert()
	items, _, err := s.Notifications(30)
	if err != nil || len(items) != 0 {
		t.Fatal("master-off event was published", items, err)
	}
	v.MonitorAlerts = false // Change a child while the master is off.
	if v, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	v.AbnormalAlerts = true
	if v, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	insert()
	items, _, err = s.Notifications(30)
	if err != nil || len(items) != 0 {
		t.Fatal("disabled child ignored", items, err)
	}
	v.MonitorAlerts = true
	if v, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	insert()
	items, _, err = s.Notifications(30)
	if err != nil || len(items) != 1 {
		t.Fatal("old alert replayed or new alert lost", items, err)
	}
}

func TestReadNotificationRetentionDoesNotResurrectEvents(t *testing.T) {
	s := testStore(t)
	v, err := s.NotificationSettings()
	if err != nil {
		t.Fatal(err)
	}
	v.RetentionDays = 7
	if _, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	old := time.Now().AddDate(0, 0, -10).Unix()
	id := ID()
	if _, err = s.DB.Exec(`INSERT INTO monitor_alerts(id,metric,state,started_at,last_observed_at,peak,threshold)VALUES(?,'cpu','active',?,?,91,80)`, id, old, now); err != nil {
		t.Fatal(err)
	}
	items, _, err := s.Notifications(30)
	if err != nil || len(items) != 1 {
		t.Fatal(items, err)
	}
	if err = s.ReadNotification(items[0].ID); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		items, unread, err := s.Notifications(30)
		if err != nil || len(items) != 0 || unread != 0 {
			t.Fatal("expired read event resurrected", items, unread, err)
		}
	}
	var sources int
	if err = s.DB.QueryRow(`SELECT count(*) FROM monitor_alerts WHERE id=?`, id).Scan(&sources); err != nil || sources != 1 {
		t.Fatal("retention deleted source history", sources, err)
	}
}

func TestNotificationWorkerMaterializesWithoutBrowserAndCancels(t *testing.T) {
	s := testStore(t)
	v, err := s.NotificationSettings()
	if err != nil {
		t.Fatal(err)
	}
	v.LoginNotifications = true
	if _, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordLoginEvent("admin", "192.0.2.11", "success"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); RunNotificationWorker(ctx, s) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var count int
		if err = s.DB.QueryRow(`SELECT count(*) FROM notifications WHERE kind='login'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no notification without GET")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("worker did not stop")
	}
	items, unread, err := s.Notifications(30)
	if err != nil || len(items) != 1 || unread != 1 {
		t.Fatal("GET duplicated worker event", items, unread, err)
	}
}

func TestNotificationPolicyHTTPLegacyFieldsConflictAndGuards(t *testing.T) {
	s := testStore(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("test-password-long"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, ID(), "admin", hash, Now()); err != nil {
		t.Fatal(err)
	}
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	var cookie *http.Cookie
	csrf := ""
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	if w := request("GET", "/api/notification-settings", ""); w.Code != 401 {
		t.Fatal("anonymous policy exposed", w.Code)
	}
	w := request("POST", "/api/login", `{"username":"admin","password":"test-password-long"}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var session accountSession
	if err = json.Unmarshal(w.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	cookie = w.Result().Cookies()[0]
	if w = request("PUT", "/api/notification-settings", `{}`); w.Code != 403 {
		t.Fatal("missing CSRF accepted", w.Code)
	}
	csrf = session.CSRF
	v, err := s.NotificationSettings()
	if err != nil {
		t.Fatal(err)
	}
	v.LoginNotifications = true
	v.AbnormalAlerts = false
	if v, err = s.SaveNotificationSettings(v, v.Revision); err != nil {
		t.Fatal(err)
	}
	legacy := map[string]any{"schedule_failures": false, "remote_failures": true, "monitor_alerts": false, "retention_days": 30, "revision": v.Revision, "updated_at": v.UpdatedAt}
	raw, _ := json.Marshal(legacy)
	if w = request("PUT", "/api/notification-settings", string(raw)); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var got NotificationSettings
	if err = json.Unmarshal(w.Body.Bytes(), &got); err != nil || !got.LoginNotifications || got.AbnormalAlerts || got.ScheduleFailures || got.MonitorAlerts || got.RetentionDays != 30 {
		t.Fatal("legacy client reset new choices", got, err)
	}
	if w = request("PUT", "/api/notification-settings", string(raw)); w.Code != 409 {
		t.Fatal("stale revision accepted", w.Code)
	}
	current, err := s.NotificationSettings()
	if err != nil || current != got {
		t.Fatal("conflict mutated settings", current, got, err)
	}
	legacy["revision"] = got.Revision
	legacy["login_notifications"] = false
	legacy["abnormal_alerts"] = true
	raw, _ = json.Marshal(legacy)
	if w = request("PUT", "/api/notification-settings", string(raw)); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err = json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.LoginNotifications || !got.AbnormalAlerts {
		t.Fatal("explicit false was ignored", got, err)
	}
}

func TestNotificationPolicyMigrationRejectsBadTimeWithoutMutation(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "migration.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,applied_at TEXT);CREATE TABLE notification_settings(id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"not-a-date", strings.Repeat("x", 41)} {
		if err = MigrateNotificationPolicy(db, bad); err == nil {
			t.Fatal("invalid date accepted")
		}
	}
	var columns int
	if err = db.QueryRow(`SELECT count(*) FROM pragma_table_info('notification_settings')`).Scan(&columns); err != nil || columns != 1 {
		t.Fatal("invalid migration mutated schema", columns, err)
	}
}
