import test from 'node:test';
import assert from 'node:assert/strict';
import { defaultNotificationSettings, notificationPreferencesDirty, refreshNotificationDraft, notificationResumeAllowed } from '../web/src/notificationSettings.ts';

const saved = () => ({ ...defaultNotificationSettings(), email_enabled: true, alert_email: 'qa@example.invalid', email_paused: true, revision: 7 });

test('server-only timestamps and pause state do not create unsaved policy edits', () => {
  const value = saved(), draft = { ...value, updated_at: 'later', email_paused: false };
  assert.equal(notificationPreferencesDirty(draft, value), false);
});
test('each persisted preference blocks resume until it is saved', () => {
  const value = saved();
  for (const [key, change] of Object.entries({ in_app: false, email_enabled: false, alert_email: 'other@example.invalid', login_notifications: true, abnormal_alerts: false, schedule_failures: false, remote_failures: false, monitor_alerts: false, retention_days: 30 })) {
    const draft = { ...value, [key]: change };
    assert.equal(notificationPreferencesDirty(draft, value), true, key);
    assert.equal(notificationResumeAllowed(draft, value), false, key);
  }
});
test('clean refresh adopts new policy revision and operational pause state', () => {
  const value = saved(), current = { ...value, revision: 8, email_paused: false, alert_email: 'new@example.invalid' };
  assert.deepEqual(refreshNotificationDraft({ ...value }, value, current), current);
});
test('read-all or unrelated refresh preserves edited recipient and its compare-and-swap revision', () => {
  const value = saved(), draft = { ...value, alert_email: 'edited@example.invalid' };
  const current = { ...value, revision: 8, email_paused: false, alert_email: 'concurrent@example.invalid' };
  const result = refreshNotificationDraft(draft, value, current);
  assert.equal(result.alert_email, draft.alert_email);
  assert.equal(result.revision, 7);
  assert.equal(result.email_paused, false);
  assert.equal(notificationResumeAllowed(result, current), false);
  assert.equal(draft.email_paused, true);
});
test('repeated refresh never silently rebases stale edits even when another operator saved matching values', () => {
  const value = saved(), draft = { ...value, alert_email: 'matching@example.invalid' };
  const current = { ...value, revision: 8, alert_email: draft.alert_email };
  const first = refreshNotificationDraft(draft, value, current);
  assert.equal(first.revision, 7);
  const second = refreshNotificationDraft(first, current, { ...current });
  assert.equal(second.revision, 7);
  assert.equal(notificationResumeAllowed(second, current), false);
});
test('resume requires saved enabled paused mail and exactly the saved revision', () => {
  const value = saved();
  assert.equal(notificationResumeAllowed({ ...value }, value), true);
  for (const patch of [{ email_enabled: false }, { email_paused: false }]) {
    const updated = { ...value, ...patch };
    assert.equal(notificationResumeAllowed({ ...updated }, updated), false);
  }
  assert.equal(notificationResumeAllowed({ ...value, revision: 6 }, value), false);
});
test('cancel takes a fresh saved copy and allows explicit resume again', () => {
  const value = saved(), concurrent = { ...value, revision: 8, alert_email: 'verified@example.invalid' };
  const discarded = { ...concurrent };
  assert.equal(notificationResumeAllowed(discarded, concurrent), true);
  discarded.alert_email = 'changed@example.invalid';
  assert.equal(concurrent.alert_email, 'verified@example.invalid');
});
test('factory and refresh return independent objects without mutating input', () => {
  const a = defaultNotificationSettings(), b = defaultNotificationSettings();
  a.in_app = false; assert.equal(b.in_app, true);
  const value = saved(), current = { ...value, email_paused: false };
  const result = refreshNotificationDraft({ ...value }, value, current);
  result.alert_email = 'edited@example.invalid';
  assert.equal(current.alert_email, value.alert_email);
});
