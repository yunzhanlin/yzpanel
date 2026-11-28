package core

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
)

func (a *Server) notificationRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/notification-settings", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		v, e := a.Store.NotificationSettings()
		if e != nil {
			fail(w, 500, "读取通知设置失败")
			return
		}
		send(w, 200, v)
	}))
	m.HandleFunc("PUT /api/notification-settings", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in struct {
			ScheduleFailures   bool    `json:"schedule_failures"`
			RemoteFailures     bool    `json:"remote_failures"`
			MonitorAlerts      bool    `json:"monitor_alerts"`
			RetentionDays      int     `json:"retention_days"`
			Revision           int64   `json:"revision"`
			UpdatedAt          string  `json:"updated_at"`
			LoginNotifications *bool   `json:"login_notifications"`
			AbnormalAlerts     *bool   `json:"abnormal_alerts"`
			InApp              *bool   `json:"in_app"`
			EmailEnabled       *bool   `json:"email_enabled"`
			AlertEmail         *string `json:"alert_email"`
			EmailPaused        bool    `json:"email_paused"` // Returned state; never writable.
		}
		if !decode(w, r, &in) {
			return
		}
		candidate, e := a.Store.NotificationSettings()
		if e != nil {
			fail(w, 500, "读取通知设置失败")
			return
		}
		candidate.ScheduleFailures = in.ScheduleFailures
		candidate.RemoteFailures = in.RemoteFailures
		candidate.MonitorAlerts = in.MonitorAlerts
		candidate.RetentionDays = in.RetentionDays
		// An older client has no new fields. Preserve them; the same revision
		// guard rejects a concurrent policy update rather than overwriting it.
		if in.LoginNotifications != nil {
			candidate.LoginNotifications = *in.LoginNotifications
		}
		if in.AbnormalAlerts != nil {
			candidate.AbnormalAlerts = *in.AbnormalAlerts
		}
		if in.InApp != nil {
			candidate.InApp = *in.InApp
		}
		if in.EmailEnabled != nil {
			candidate.EmailEnabled = *in.EmailEnabled
		}
		if in.AlertEmail != nil {
			candidate.AlertEmail = *in.AlertEmail
		}
		v, e := a.Store.SaveNotificationSettings(candidate, in.Revision)
		if e != nil {
			if errors.Is(e, errNotificationMailRecipient) || errors.Is(e, errNotificationSMTPNotReady) || errors.Is(e, errNotificationMailDisabled) {
				fail(w, 400, e.Error())
				return
			}
			fail(w, 409, "通知设置已变化或保留天数无效")
			return
		}
		_ = a.Store.Audit(u.Username, "notification.settings", "notifications", "success")
		send(w, 200, v)
	}))
	m.HandleFunc("GET /api/notification-mail", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		v, err := a.Store.NotificationSettings()
		if err != nil {
			fail(w, 500, "读取通知策略失败")
			return
		}
		smtp, err := a.Store.SMTPSettings()
		if err != nil {
			fail(w, 500, "读取邮件服务失败")
			return
		}
		items, err := a.Store.NotificationDeliveries()
		if err != nil {
			fail(w, 500, "读取发送记录失败")
			return
		}
		var pending int
		if v.EmailEnabled && !v.EmailPaused {
			err = a.Store.DB.QueryRow(`SELECT count(*) FROM notifications n WHERE NOT EXISTS(SELECT 1 FROM notification_deliveries d WHERE d.notification_id=n.id)`).Scan(&pending)
			if err != nil {
				fail(w, 500, "读取待发送通知失败")
				return
			}
		}
		send(w, 200, map[string]any{"deliveries": items, "smtp_ready": notificationSMTPReady(smtp), "email_paused": v.EmailPaused, "pending": pending, "hourly_attempt_limit": 20})
	}))
	m.HandleFunc("POST /api/notification-mail/resume", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in struct {
			Revision int64 `json:"revision"`
		}
		if !decode(w, r, &in) {
			return
		}
		v, err := a.Store.NotificationSettings()
		if err != nil {
			fail(w, 500, "读取通知策略失败")
			return
		}
		v, err = a.Store.resumeNotificationMail(in.Revision, u.Username)
		if err != nil {
			if errors.Is(err, errNotificationMailRecipient) || errors.Is(err, errNotificationSMTPNotReady) || errors.Is(err, errNotificationMailDisabled) {
				fail(w, 400, err.Error())
				return
			}
			fail(w, 409, "通知策略已变化，请刷新后重试")
			return
		}
		send(w, 200, v)
	}))
	m.HandleFunc("GET /api/notifications", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		items, unread, e := a.Store.Notifications(limit)
		if e != nil {
			fail(w, 500, "读取站内通知失败")
			return
		}
		send(w, 200, map[string]any{"notifications": items, "unread": unread})
	}))
	m.HandleFunc("POST /api/notifications/{id}/read", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in struct{}
		if !decode(w, r, &in) {
			return
		}
		id := r.PathValue("id")
		if e := a.Store.ReadNotification(id); e != nil {
			if errors.Is(e, sql.ErrNoRows) {
				fail(w, 404, "通知不存在")
			} else {
				fail(w, 500, "更新通知失败")
			}
			return
		}
		_ = a.Store.Audit(u.Username, "notification.read", id, "success")
		send(w, 200, map[string]bool{"read": true})
	}))
	m.HandleFunc("POST /api/notifications/read-all", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in struct{}
		if !decode(w, r, &in) {
			return
		}
		if e := a.Store.ReadAllNotifications(); e != nil {
			fail(w, 500, "更新通知失败")
			return
		}
		_ = a.Store.Audit(u.Username, "notification.read_all", "notifications", "success")
		send(w, 200, map[string]bool{"read": true})
	}))
}
