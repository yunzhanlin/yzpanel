package core

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var (
	errNotificationMailRecipient = errors.New("告警邮箱无效，请填写一个完整邮箱地址")
	errNotificationMailDisabled  = errors.New("请先启用邮件通知")
	errNotificationSMTPNotReady  = errors.New("请先配置并启用有效的 SMTP 服务")
)

func notificationSMTPReady(v SMTPSettings) bool {
	_, err := validateSMTPSettings(smtpSettingsInput{SMTPSettings: v})
	return err == nil && v.Enabled && (v.Username == "" || v.HasPassword)
}

func (s *Store) resumeNotificationMail(expectedRevision int64, actor string) (NotificationSettings, error) {
	s.notificationMu.Lock()
	defer s.notificationMu.Unlock()
	if err := s.syncNotificationsLocked(); err != nil {
		return NotificationSettings{}, err
	}
	v, err := s.NotificationSettings()
	if err != nil {
		return v, err
	}
	if expectedRevision < 1 || v.Revision != expectedRevision {
		return v, sql.ErrNoRows
	}
	if !v.EmailEnabled {
		return v, errNotificationMailDisabled
	}
	if !validMailAddress(v.AlertEmail) {
		return v, errNotificationMailRecipient
	}
	// Replaying an already completed resume cannot discard new pending mail.
	if !v.EmailPaused {
		return v, nil
	}
	smtp, err := s.SMTPSettings()
	if err != nil {
		return v, err
	}
	if !notificationSMTPReady(smtp) {
		return v, errNotificationSMTPNotReady
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return v, err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`INSERT OR IGNORE INTO notification_deliveries(notification_id,state,recipient,attempted_at,finished_at,code) SELECT id,'suppressed','',0,?,'recovery_baseline' FROM notifications`, time.Now().Unix()); err != nil {
		return v, err
	}
	if _, err = tx.Exec(`UPDATE notification_mail_state SET paused=0 WHERE id=1 AND paused=1`); err != nil {
		return v, err
	}
	if _, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at)VALUES(?,'notification.mail.resume','notifications','success',?)`, actor, Now()); err != nil {
		return v, err
	}
	if err = tx.Commit(); err != nil {
		return v, err
	}
	// Resuming operational delivery does not rewrite the restored configuration
	// revision; its independent state/audit is enough for a safe idempotent replay.
	return s.NotificationSettings()
}

type notificationMailSender func(context.Context, SMTPSettings, string, string, string, string) error

type NotificationDelivery struct {
	NotificationID string `json:"notification_id"`
	State          string `json:"state"`
	Recipient      string `json:"recipient"`
	AttemptedAt    int64  `json:"attempted_at"`
	FinishedAt     int64  `json:"finished_at"`
	Code           string `json:"code"`
}

// Attempting is a durable one-shot reservation. A process restart never treats
// a missing SMTP response as permission to replay an external side effect.
func (s *Store) recoverNotificationMailAttempts() error {
	s.notificationMailMu.Lock()
	defer s.notificationMailMu.Unlock()
	s.notificationMu.Lock()
	defer s.notificationMu.Unlock()
	_, err := s.DB.Exec(`UPDATE notification_deliveries SET state='uncertain',finished_at=?,code='process_interrupted' WHERE state='attempting'`, time.Now().Unix())
	return err
}

func notificationMailContent(n Notification) (string, string) {
	title := map[string]string{"login": "账户登录", "schedule": "计划任务失败", "remote": "远端备份失败", "monitor": "资源告警"}[n.Kind]
	if title == "" {
		title = "运维通知"
	}
	// Message, Title and SourceID may contain operator names or raw script
	// errors. External mail contains only controlled text and a non-secret ID.
	body := fmt.Sprintf("通知类型：%s\n发生时间（UTC）：%s\n通知编号：%s\n\n请登录面板查看详情。邮件不包含脚本输出、登录令牌或面板安全入口。\n", title, time.Unix(n.CreatedAt, 0).UTC().Format(time.RFC3339), n.ID)
	return "云栈面板：" + title, body
}

func (s *Store) deliverNextNotificationMail(ctx context.Context, deliver notificationMailSender) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !s.notificationMailMu.TryLock() {
		return nil
	}
	defer s.notificationMailMu.Unlock()
	if deliver == nil {
		deliver = func(ctx context.Context, v SMTPSettings, p, r, subject, body string) error {
			return smtpDeliver(ctx, v, p, r, subject, body, nil)
		}
	}
	n, settings, password, recipient, err := s.claimNotificationMail()
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	subject, body := notificationMailContent(n)
	err = deliver(ctx, settings, password, recipient, subject, body)
	state, code := "accepted", "smtp_accepted"
	if err != nil {
		state, code = "failed", "smtp_failed"
		var uncertain *smtpDeliveryUncertainError
		if errors.As(err, &uncertain) {
			state, code = "uncertain", "smtp_response_unconfirmed"
		}
	}
	// Never persist provider errors: they can echo SMTP credentials or content.
	tx, e := s.DB.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	result, e := tx.Exec(`UPDATE notification_deliveries SET state=?,finished_at=?,code=? WHERE notification_id=? AND state='attempting'`, state, time.Now().Unix(), code, n.ID)
	if e != nil {
		return e
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return errors.New("notification delivery reservation changed")
	}
	if _, e = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at)VALUES('system','notification.mail.result',?,?,?)`, n.ID, state, Now()); e != nil {
		return e
	}
	return tx.Commit()
}

func (s *Store) claimNotificationMail() (Notification, SMTPSettings, string, string, error) {
	s.notificationMu.Lock()
	defer s.notificationMu.Unlock()
	var n Notification
	v, err := s.NotificationSettings()
	if err != nil {
		return n, SMTPSettings{}, "", "", err
	}
	if !v.EmailEnabled || v.EmailPaused {
		return n, SMTPSettings{}, "", "", sql.ErrNoRows
	}
	if !validMailAddress(v.AlertEmail) {
		return n, SMTPSettings{}, "", "", errNotificationMailRecipient
	}
	smtp, err := s.SMTPSettings()
	if err != nil {
		return n, smtp, "", "", err
	}
	if !notificationSMTPReady(smtp) {
		return n, smtp, "", "", sql.ErrNoRows
	}
	password, err := s.smtpPassword()
	if err != nil {
		return n, smtp, "", "", errors.New("notification SMTP credential unavailable")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return n, smtp, "", "", err
	}
	defer tx.Rollback()
	var recent int
	if err = tx.QueryRow(`SELECT count(*) FROM notification_deliveries WHERE attempted_at>=? AND attempted_at>0`, time.Now().Add(-time.Hour).Unix()).Scan(&recent); err != nil {
		return n, smtp, "", "", err
	}
	if recent >= 20 {
		return n, smtp, "", "", sql.ErrNoRows
	}
	err = tx.QueryRow(`SELECT n.id,n.kind,n.created_at FROM notifications n WHERE NOT EXISTS(SELECT 1 FROM notification_deliveries d WHERE d.notification_id=n.id) ORDER BY n.created_at DESC,n.rowid DESC LIMIT 1`).Scan(&n.ID, &n.Kind, &n.CreatedAt)
	if err != nil {
		return n, smtp, "", "", err
	}
	if _, err = tx.Exec(`INSERT INTO notification_deliveries(notification_id,state,recipient,attempted_at,finished_at,code)VALUES(?,'attempting',?,?,0,'smtp_attempt')`, n.ID, v.AlertEmail, time.Now().Unix()); err != nil {
		return n, smtp, "", "", err
	}
	if _, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at)VALUES('system','notification.mail.request',?,'requested',?)`, n.ID, Now()); err != nil {
		return n, smtp, "", "", err
	}
	if err = tx.Commit(); err != nil {
		return n, smtp, "", "", err
	}
	return n, smtp, password, v.AlertEmail, nil
}

func (s *Store) NotificationDeliveries() ([]NotificationDelivery, error) {
	rows, err := s.DB.Query(`SELECT notification_id,state,recipient,attempted_at,finished_at,code FROM notification_deliveries WHERE state<>'suppressed' ORDER BY attempted_at DESC,notification_id LIMIT 20`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NotificationDelivery{}
	for rows.Next() {
		var v NotificationDelivery
		if err = rows.Scan(&v.NotificationID, &v.State, &v.Recipient, &v.AttemptedAt, &v.FinishedAt, &v.Code); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
