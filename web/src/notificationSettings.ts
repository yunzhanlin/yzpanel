export interface NotificationSettings {
  in_app: boolean;
  email_enabled: boolean;
  alert_email: string;
  email_paused: boolean;
  login_notifications: boolean;
  abnormal_alerts: boolean;
  schedule_failures: boolean;
  remote_failures: boolean;
  monitor_alerts: boolean;
  retention_days: number;
  revision: number;
  updated_at: string;
}
export const defaultNotificationSettings = (): NotificationSettings => ({
  in_app: true, email_enabled: false, alert_email: "", email_paused: false,
  login_notifications: false, abnormal_alerts: true, schedule_failures: true,
  remote_failures: true, monitor_alerts: true, retention_days: 90, revision: 1, updated_at: "",
});
const preferenceKeys = ["in_app", "email_enabled", "alert_email", "login_notifications", "abnormal_alerts", "schedule_failures", "remote_failures", "monitor_alerts", "retention_days"] as const;
export function notificationPreferencesDirty(draft: NotificationSettings, saved: NotificationSettings) {
  return preferenceKeys.some(key => draft[key] !== saved[key]);
}
// An unrelated refresh may advance saved state, but must not silently rebase an
// operator's edits onto a newer recipient/configuration revision.
export function refreshNotificationDraft(draft: NotificationSettings, saved: NotificationSettings, current: NotificationSettings): NotificationSettings {
  return notificationPreferencesDirty(draft, saved) || draft.revision !== saved.revision
    ? { ...draft, email_paused: current.email_paused } : { ...current };
}
export function notificationResumeAllowed(draft: NotificationSettings, saved: NotificationSettings) {
  return saved.email_enabled && saved.email_paused && draft.revision === saved.revision && !notificationPreferencesDirty(draft, saved);
}
