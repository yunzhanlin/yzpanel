import test from 'node:test';
import assert from 'node:assert/strict';
import { scheduleNextRunHint, validScheduleTimestamp } from '../web/src/scheduleTiming.ts';

const now = Date.parse('2026-11-21T04:00:00Z');
const seconds = now / 1000;
test('future scheduler times render relative minutes, hours and days without predicting a run', () => {
  for (const [offset, label] of [[1, '（1 分钟内）'], [59, '（1 分钟内）'], [60, '（约 1 分钟）'],
    [36 * 60, '（约 36 分钟）'], [3600, '（约 1 小时）'], [9 * 3600, '（约 9 小时）'],
    [86400, '（约 1 天）'], [19 * 86400, '（约 19 天）']]) {
    assert.equal(scheduleNextRunHint(seconds + offset, now), label);
  }
});
test('the same next_run_at naturally crosses a minute boundary and becomes due without declaring execution', () => {
  const next = seconds + 60;
  assert.equal(scheduleNextRunHint(next, now), '（约 1 分钟）');
  assert.equal(scheduleNextRunHint(next, now + 5_000), '（1 分钟内）');
  assert.equal(scheduleNextRunHint(next, now + 60_000), '已到计划时间');
  assert.equal(scheduleNextRunHint(next, now + 86400_000), '已到计划时间');
});
test('unknown or corrupt scheduler/clock values never fabricate a timestamp or relative deadline', () => {
  for (const value of [undefined, null, 0, -1, NaN, Infinity, 1e20, '1795233600', {}, seconds + .5]) {
    assert.equal(validScheduleTimestamp(value), false);
    assert.equal(scheduleNextRunHint(value, now), '');
  }
  for (const clock of [NaN, Infinity, 1e20, '1795233600000', now + .5]) assert.equal(scheduleNextRunHint(seconds, clock), '');
});
test('timezone and DST do not alter elapsed duration; only the absolute date renderer uses the display zone', () => {
  const previous = process.env.TZ;
  try {
    for (const zone of ['UTC', 'Asia/Shanghai', 'America/New_York']) {
      process.env.TZ = zone;
      const before = Date.parse('2026-11-01T05:30:00Z'), after = Date.parse('2026-11-01T06:30:00Z') / 1000;
      assert.equal(scheduleNextRunHint(after, before), '（约 1 小时）');
    }
  } finally { if (previous === undefined) delete process.env.TZ; else process.env.TZ = previous; }
});
