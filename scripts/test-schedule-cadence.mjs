import test from 'node:test';
import assert from 'node:assert/strict';
import { scheduleText, scheduleCron, schedulePayload } from '../web/src/scheduleCadence.ts';

const input = { schedule_type: 'monthly', day_of_month: 31, minute: 5, hour: 4, weekday: 1, timezone: 'Pacific/Apia', script: 'private original', revision: 9 };
test('monthly day is explicit in human and cron representations and payload retains the original timezone/identity', () => {
  assert.equal(scheduleText(input), '每月 31 日 04:05');
  assert.equal(scheduleCron(input), '5 4 31 * *');
  assert.deepEqual(schedulePayload(input), input);
  assert.notEqual(schedulePayload(input), input);
});
test('changing cadence clears an editor-only monthly day without mutating existing saved values', () => {
  const daily = { ...input, schedule_type: 'daily' };
  assert.equal(schedulePayload(daily).day_of_month, 0);
  assert.equal(daily.day_of_month, 31);
  assert.equal(scheduleText(daily), '每天 04:05');
  assert.equal(scheduleCron(daily), '5 4 * * *');
  const weekly = { ...daily, schedule_type: 'weekly' };
  assert.equal(scheduleText(weekly), '每周一 04:05');
  assert.equal(scheduleCron(weekly), '5 4 * * 1');
  const hourly = { ...daily, schedule_type: 'hourly' };
  assert.equal(scheduleText(hourly), '每小时 05 分');
  assert.equal(scheduleCron(hourly), '5 * * * *');
});
test('legacy responses without monthly fields round trip through the existing cadence without a fabricated monthly date', () => {
  const { day_of_month, ...legacy } = { ...input, schedule_type: 'weekly' };
  assert.equal(schedulePayload(legacy).day_of_month, 0);
  assert.equal(scheduleCron(legacy), '5 4 * * 1');
  assert.equal('day_of_month' in legacy, false);
});
