package core

import (
	"database/sql"
	"strings"
	"time"
)

type Notification struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	Severity  string `json:"severity"`
	Source    string `json:"source"`
	SourceID  string `json:"source_id"`
	CreatedAt int64  `json:"created_at"`
	ReadAt    int64  `json:"read_at,omitempty"`
}

type NotificationSettings struct {
	InApp              bool   `json:"in_app"`
	EmailEnabled       bool   `json:"email_enabled"`
	AlertEmail         string `json:"alert_email"`
	EmailPaused        bool   `json:"email_paused"`
	LoginNotifications bool   `json:"login_notifications"`
	AbnormalAlerts     bool   `json:"abnormal_alerts"`
	ScheduleFailures   bool   `json:"schedule_failures"`
	RemoteFailures     bool   `json:"remote_failures"`
	MonitorAlerts      bool   `json:"monitor_alerts"`
	RetentionDays      int    `json:"retention_days"`
	Revision           int64  `json:"revision"`
	UpdatedAt          string `json:"updated_at"`
}

func (s *Store) migrateNotifications() error {
	_, e := s.DB.Exec(`CREATE TABLE IF NOT EXISTS notifications(
id TEXT PRIMARY KEY,kind TEXT NOT NULL,title TEXT NOT NULL,message TEXT NOT NULL,severity TEXT NOT NULL CHECK(severity IN ('info','warning','critical')),
source TEXT NOT NULL,source_id TEXT NOT NULL,created_at INTEGER NOT NULL,read_at INTEGER NOT NULL DEFAULT 0,UNIQUE(source,source_id));
CREATE INDEX IF NOT EXISTS notifications_recent ON notifications(created_at DESC);
CREATE INDEX IF NOT EXISTS notifications_unread ON notifications(read_at,created_at DESC);
CREATE TABLE IF NOT EXISTS notification_settings(
id INTEGER PRIMARY KEY CHECK(id=1),schedule_failures INTEGER NOT NULL CHECK(schedule_failures IN (0,1)),remote_failures INTEGER NOT NULL CHECK(remote_failures IN (0,1)),monitor_alerts INTEGER NOT NULL CHECK(monitor_alerts IN (0,1)),retention_days INTEGER NOT NULL CHECK(retention_days BETWEEN 7 AND 365),revision INTEGER NOT NULL CHECK(revision>0),updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notification_exclusions(source TEXT NOT NULL,source_id TEXT NOT NULL,PRIMARY KEY(source,source_id));
INSERT OR IGNORE INTO notification_settings(id,schedule_failures,remote_failures,monitor_alerts,retention_days,revision,updated_at) VALUES(1,1,1,1,90,1,strftime('%Y-%m-%dT%H:%M:%SZ','now'));
INSERT OR IGNORE INTO schema_migrations VALUES(24,strftime('%Y-%m-%dT%H:%M:%SZ','now'));
INSERT OR IGNORE INTO schema_migrations VALUES(25,strftime('%Y-%m-%dT%H:%M:%SZ','now'));
INSERT OR IGNORE INTO schema_migrations VALUES(26,strftime('%Y-%m-%dT%H:%M:%SZ','now'));`)
	return e
}

func (s *Store) syncNotifications() error {
	s.notificationMu.Lock()
	defer s.notificationMu.Unlock()
	return s.syncNotificationsLocked()
}

func (s *Store) syncNotificationsLocked() error {
	settings, e := s.NotificationSettings()
	if e != nil {
		return e
	}
	if settings.LoginNotifications {
		_, e = s.DB.Exec(`INSERT OR IGNORE INTO notifications(id,kind,title,message,severity,source,source_id,created_at,in_app,read_at)
SELECT lower(hex(randomblob(16))),'login','面板登录',username||' 从 '||ip||' 登录面板','info','login_event',CAST(id AS TEXT),CAST(strftime('%s',created_at) AS INTEGER),(SELECT in_app FROM notification_channels WHERE id=1),CASE WHEN (SELECT in_app FROM notification_channels WHERE id=1)=1 THEN 0 ELSE CAST(strftime('%s','now') AS INTEGER) END
FROM login_events WHERE result='success' AND NOT EXISTS (SELECT 1 FROM notification_exclusions x WHERE x.source='login_event' AND x.source_id=CAST(login_events.id AS TEXT))`)
	}
	if e == nil && settings.AbnormalAlerts && settings.ScheduleFailures {
		_, e = s.DB.Exec(`INSERT OR IGNORE INTO notifications(id,kind,title,message,severity,source,source_id,created_at,in_app,read_at)
SELECT lower(hex(randomblob(16))),'schedule','计划任务失败',schedule_name||'：'||COALESCE(NULLIF(error,''),NULLIF(log,''),'执行失败'),'critical','schedule_run',id,scheduled_for,(SELECT in_app FROM notification_channels WHERE id=1),CASE WHEN (SELECT in_app FROM notification_channels WHERE id=1)=1 THEN 0 ELSE CAST(strftime('%s','now') AS INTEGER) END
FROM schedule_runs WHERE state='failed' AND NOT EXISTS (SELECT 1 FROM notification_exclusions x WHERE x.source='schedule_run' AND x.source_id=schedule_runs.id)`)
	}
	if e == nil && settings.AbnormalAlerts && settings.RemoteFailures {
		_, e = s.DB.Exec(`INSERT OR IGNORE INTO notifications(id,kind,title,message,severity,source,source_id,created_at,in_app,read_at)
SELECT lower(hex(randomblob(16))),'remote','远端备份失败',r.name||'：'||COALESCE(NULLIF(c.error,''),'传输失败'),'warning','remote_copy',c.id,CAST(strftime('%s',c.created_at) AS INTEGER),(SELECT in_app FROM notification_channels WHERE id=1),CASE WHEN (SELECT in_app FROM notification_channels WHERE id=1)=1 THEN 0 ELSE CAST(strftime('%s','now') AS INTEGER) END
FROM backup_remote_copies c JOIN backup_remotes r ON r.id=c.remote_id WHERE c.state='failed' AND NOT EXISTS (SELECT 1 FROM notification_exclusions x WHERE x.source='remote_copy' AND x.source_id=c.id);
INSERT OR IGNORE INTO notifications(id,kind,title,message,severity,source,source_id,created_at,in_app,read_at)
SELECT lower(hex(randomblob(16))),'remote','MariaDB 远端备份失败',r.name||'：'||COALESCE(NULLIF(c.error,''),'传输失败'),'warning','mariadb_remote_copy',c.id,CAST(strftime('%s',c.created_at) AS INTEGER),(SELECT in_app FROM notification_channels WHERE id=1),CASE WHEN (SELECT in_app FROM notification_channels WHERE id=1)=1 THEN 0 ELSE CAST(strftime('%s','now') AS INTEGER) END
FROM mariadb_remote_copies c JOIN backup_remotes r ON r.id=c.remote_id WHERE c.state='failed' AND NOT EXISTS (SELECT 1 FROM notification_exclusions x WHERE x.source='mariadb_remote_copy' AND x.source_id=c.id);
INSERT OR IGNORE INTO notifications(id,kind,title,message,severity,source,source_id,created_at,in_app,read_at)
SELECT lower(hex(randomblob(16))),'remote','控制面远端备份失败',r.name||'：'||COALESCE(NULLIF(c.error,''),'传输失败'),'warning','system_remote_copy',c.id,CAST(strftime('%s',c.created_at) AS INTEGER),(SELECT in_app FROM notification_channels WHERE id=1),CASE WHEN (SELECT in_app FROM notification_channels WHERE id=1)=1 THEN 0 ELSE CAST(strftime('%s','now') AS INTEGER) END
FROM system_remote_copies c JOIN backup_remotes r ON r.id=c.remote_id WHERE c.state='failed' AND NOT EXISTS (SELECT 1 FROM notification_exclusions x WHERE x.source='system_remote_copy' AND x.source_id=c.id)`)
	}
	if e == nil && settings.AbnormalAlerts && settings.MonitorAlerts {
		_, e = s.DB.Exec(`INSERT OR IGNORE INTO notifications(id,kind,title,message,severity,source,source_id,created_at,in_app,read_at)
SELECT lower(hex(randomblob(16))),'monitor','资源告警',metric||' 当前峰值 '||printf('%.1f',peak)||'，阈值 '||printf('%.1f',threshold),'critical','monitor_alert',id,started_at,(SELECT in_app FROM notification_channels WHERE id=1),CASE WHEN (SELECT in_app FROM notification_channels WHERE id=1)=1 THEN 0 ELSE CAST(strftime('%s','now') AS INTEGER) END
		FROM monitor_alerts WHERE NOT EXISTS (SELECT 1 FROM notification_exclusions x WHERE x.source='monitor_alert' AND x.source_id=monitor_alerts.id)`)
	}
	if e == nil {
		// Keep the source tombstone before expiring a read notification. Otherwise
		// the next background poll would recreate it as unread from old history.
		tx, err := s.DB.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		cutoff := time.Now().AddDate(0, 0, -settings.RetentionDays).Unix()
		if _, e = tx.Exec(`INSERT OR IGNORE INTO notification_exclusions SELECT source,source_id FROM notifications WHERE read_at>0 AND created_at<?`, cutoff); e == nil {
			_, e = tx.Exec(`DELETE FROM notifications WHERE read_at>0 AND created_at<?`, cutoff)
		}
		if e == nil {
			e = tx.Commit()
		}
	}
	return e
}

func (s *Store) NotificationSettings() (NotificationSettings, error) {
	return scanNotificationSettings(s.DB.QueryRow(notificationSettingsSelect))
}

const notificationSettingsSelect = `SELECT s.schedule_failures,s.remote_failures,s.monitor_alerts,s.retention_days,s.revision,s.updated_at,s.login_notifications,s.abnormal_alerts,c.in_app,c.email_enabled,c.alert_email,m.paused FROM notification_settings s JOIN notification_channels c ON c.id=s.id JOIN notification_mail_state m ON m.id=s.id WHERE s.id=1`

func scanNotificationSettings(row interface{ Scan(...any) error }) (NotificationSettings, error) {
	var v NotificationSettings
	e := row.Scan(&v.ScheduleFailures, &v.RemoteFailures, &v.MonitorAlerts, &v.RetentionDays, &v.Revision, &v.UpdatedAt, &v.LoginNotifications, &v.AbnormalAlerts, &v.InApp, &v.EmailEnabled, &v.AlertEmail, &v.EmailPaused)
	return v, e
}

func (s *Store) SaveNotificationSettings(v NotificationSettings, expectedRevision int64) (NotificationSettings, error) {
	return s.saveNotificationSettings(v, expectedRevision)
}

func (s *Store) saveNotificationSettings(v NotificationSettings, expectedRevision int64) (NotificationSettings, error) {
	s.notificationMu.Lock()
	defer s.notificationMu.Unlock()
	if v.RetentionDays < 7 || v.RetentionDays > 365 || expectedRevision < 1 {
		return NotificationSettings{}, sql.ErrNoRows
	}
	// Flush events allowed by the old policy before switching it. Events that
	// happened while a source was disabled must not replay on re-enablement.
	if e := s.syncNotificationsLocked(); e != nil {
		return NotificationSettings{}, e
	}
	current, e := s.NotificationSettings()
	if e != nil {
		return NotificationSettings{}, e
	}
	if current.Revision != expectedRevision {
		return NotificationSettings{}, sql.ErrNoRows
	}
	v.AlertEmail = strings.TrimSpace(v.AlertEmail)
	if (v.AlertEmail != "" && !validMailAddress(v.AlertEmail)) || (v.EmailEnabled && !validMailAddress(v.AlertEmail)) {
		return NotificationSettings{}, errNotificationMailRecipient
	}
	resetMail := v.EmailEnabled && (!current.EmailEnabled || current.AlertEmail != v.AlertEmail)
	if resetMail {
		settings, e := s.SMTPSettings()
		if e != nil {
			return NotificationSettings{}, e
		}
		if !notificationSMTPReady(settings) {
			return NotificationSettings{}, errNotificationSMTPNotReady
		}
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return NotificationSettings{}, e
	}
	defer tx.Rollback()
	old, e := scanNotificationSettings(tx.QueryRow(notificationSettingsSelect))
	if e != nil {
		return NotificationSettings{}, e
	}
	if old.Revision != expectedRevision {
		return NotificationSettings{}, sql.ErrNoRows
	}
	if !old.LoginNotifications && v.LoginNotifications {
		if _, e = tx.Exec(`INSERT OR IGNORE INTO notification_exclusions SELECT 'login_event',CAST(id AS TEXT) FROM login_events WHERE result='success'`); e != nil {
			return NotificationSettings{}, e
		}
	}
	if (!old.AbnormalAlerts || !old.ScheduleFailures) && v.AbnormalAlerts && v.ScheduleFailures {
		if _, e = tx.Exec(`INSERT OR IGNORE INTO notification_exclusions SELECT 'schedule_run',id FROM schedule_runs WHERE state='failed'`); e != nil {
			return NotificationSettings{}, e
		}
	}
	if (!old.AbnormalAlerts || !old.RemoteFailures) && v.AbnormalAlerts && v.RemoteFailures {
		if _, e = tx.Exec(`INSERT OR IGNORE INTO notification_exclusions SELECT 'remote_copy',id FROM backup_remote_copies WHERE state='failed'; INSERT OR IGNORE INTO notification_exclusions SELECT 'mariadb_remote_copy',id FROM mariadb_remote_copies WHERE state='failed'; INSERT OR IGNORE INTO notification_exclusions SELECT 'system_remote_copy',id FROM system_remote_copies WHERE state='failed'`); e != nil {
			return NotificationSettings{}, e
		}
	}
	if (!old.AbnormalAlerts || !old.MonitorAlerts) && v.AbnormalAlerts && v.MonitorAlerts {
		if _, e = tx.Exec(`INSERT OR IGNORE INTO notification_exclusions SELECT 'monitor_alert',id FROM monitor_alerts`); e != nil {
			return NotificationSettings{}, e
		}
	}
	result, e := tx.Exec(`UPDATE notification_settings SET schedule_failures=?,remote_failures=?,monitor_alerts=?,retention_days=?,login_notifications=?,abnormal_alerts=?,revision=revision+1,updated_at=? WHERE id=1 AND revision=?`, v.ScheduleFailures, v.RemoteFailures, v.MonitorAlerts, v.RetentionDays, v.LoginNotifications, v.AbnormalAlerts, Now(), expectedRevision)
	if e != nil {
		return NotificationSettings{}, e
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return NotificationSettings{}, sql.ErrNoRows
	}
	if _, e = tx.Exec(`UPDATE notification_channels SET in_app=?,email_enabled=?,alert_email=? WHERE id=1`, v.InApp, v.EmailEnabled, v.AlertEmail); e != nil {
		return NotificationSettings{}, e
	}
	if resetMail {
		// No historical replay on enable, recipient change, or explicit recovery
		// resume. IDs remain stable even when SQLite reuses an expired rowid.
		if _, e = tx.Exec(`INSERT OR IGNORE INTO notification_deliveries(notification_id,state,recipient,attempted_at,finished_at,code) SELECT id,'suppressed','',0,?,'policy_baseline' FROM notifications`, time.Now().Unix()); e != nil {
			return NotificationSettings{}, e
		}
		if _, e = tx.Exec(`UPDATE notification_mail_state SET paused=0 WHERE id=1`); e != nil {
			return NotificationSettings{}, e
		}
	}
	if e = tx.Commit(); e != nil {
		return NotificationSettings{}, e
	}
	return s.NotificationSettings()
}

func (s *Store) Notifications(limit int) ([]Notification, int, error) {
	if limit < 1 || limit > 100 {
		limit = 30
	}
	if e := s.syncNotifications(); e != nil {
		return nil, 0, e
	}
	rows, e := s.DB.Query(`SELECT id,kind,title,message,severity,source,source_id,created_at,read_at FROM notifications WHERE in_app=1 ORDER BY created_at DESC,rowid DESC LIMIT ?`, limit)
	if e != nil {
		return nil, 0, e
	}
	defer rows.Close()
	out := []Notification{}
	for rows.Next() {
		var v Notification
		if e = rows.Scan(&v.ID, &v.Kind, &v.Title, &v.Message, &v.Severity, &v.Source, &v.SourceID, &v.CreatedAt, &v.ReadAt); e != nil {
			return nil, 0, e
		}
		out = append(out, v)
	}
	var unread int
	if e = rows.Err(); e == nil {
		e = s.DB.QueryRow(`SELECT count(*) FROM notifications WHERE in_app=1 AND read_at=0`).Scan(&unread)
	}
	return out, unread, e
}

func (s *Store) ReadNotification(id string) error {
	if !ValidID(id) {
		return sql.ErrNoRows
	}
	result, e := s.DB.Exec(`UPDATE notifications SET read_at=? WHERE id=? AND in_app=1 AND read_at=0`, time.Now().Unix(), id)
	if e != nil {
		return e
	}
	if n, _ := result.RowsAffected(); n == 0 {
		var exists int
		if e = s.DB.QueryRow(`SELECT count(*) FROM notifications WHERE id=? AND in_app=1`, id).Scan(&exists); e != nil || exists == 0 {
			return sql.ErrNoRows
		}
	}
	return nil
}

func (s *Store) ReadAllNotifications() error {
	if e := s.syncNotifications(); e != nil {
		return e
	}
	_, e := s.DB.Exec(`UPDATE notifications SET read_at=? WHERE in_app=1 AND read_at=0`, time.Now().Unix())
	return e
}
