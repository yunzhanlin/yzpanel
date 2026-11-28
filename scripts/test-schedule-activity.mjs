import test from 'node:test';
import assert from 'node:assert/strict';
import { countScheduleStartsToday } from '../web/src/scheduleActivity.ts';

const at = value => Date.parse(value) / 1000;

test('an overdue restored schedule counts on its real execution day, not its old due date', () => {
  const restored = [
    { scheduled_for: 1792411140, started_at: 1792609725, finished_at: 1792609727 },
    { scheduled_for: 1792324740, started_at: 1792324740, finished_at: 1792324742 },
  ];
  assert.equal(countScheduleStartsToday(restored, Date.parse('2026-10-21T19:42:11Z'), 'Asia/Shanghai'), 1);
});
test('panel timezone determines the day around midnight and year boundaries', () => {
  const runs = [{ started_at: at('2026-12-31T15:59:59Z') }, { started_at: at('2026-12-31T16:00:00Z') }];
  const now = Date.parse('2026-12-31T23:30:00Z');
  assert.equal(countScheduleStartsToday(runs, now, 'Asia/Shanghai'), 1);
  assert.equal(countScheduleStartsToday(runs, now, 'UTC'), 2);
});
test('a run started yesterday is not counted merely because it finished today', () => {
  const now = Date.parse('2026-10-22T00:10:00Z');
  const runs = [{ started_at: at('2026-10-21T23:59:59Z'), finished_at: at('2026-10-22T00:00:10Z') }];
  assert.equal(countScheduleStartsToday(runs, now, 'UTC'), 0);
});
test('manual, running and failed attempts with actual starts count; unstarted queued/skipped records do not', () => {
  const start = at('2026-10-22T02:00:00Z');
  const runs = [
    { trigger: 'manual', state: 'succeeded', started_at: start },
    { state: 'running', started_at: start },
    { state: 'failed', started_at: start },
    { state: 'queued', scheduled_for: start },
    { state: 'skipped', started_at: 0, scheduled_for: start },
  ];
  assert.equal(countScheduleStartsToday(runs, start * 1000, 'UTC'), 3);
});
test('both repeated local hours during DST fallback belong to the same calendar day', () => {
  const runs = ['2026-11-01T03:59:59Z', '2026-11-01T05:30:00Z', '2026-11-01T06:30:00Z'].map(value => ({ started_at: at(value) }));
  assert.equal(countScheduleStartsToday(runs, Date.parse('2026-11-01T12:00:00Z'), 'America/New_York'), 2);
});
test('browser or Node local timezone cannot override the chosen panel timezone', () => {
  const previous = process.env.TZ;
  try {
    for (const zone of ['UTC', 'Pacific/Honolulu', 'Asia/Tokyo']) {
      process.env.TZ = zone;
      assert.equal(countScheduleStartsToday([{ started_at: at('2026-10-21T16:30:00Z') }], Date.parse('2026-10-22T01:00:00Z'), 'Asia/Shanghai'), 1);
    }
  } finally { if (previous === undefined) delete process.env.TZ; else process.env.TZ = previous; }
});
test('missing, corrupt and out-of-range timestamps never fabricate an execution', () => {
  const runs = [undefined, null, 0, -1, NaN, Infinity, 1e30, '1792609725'].map(started_at => ({ started_at }));
  assert.equal(countScheduleStartsToday(runs, Date.parse('2026-10-22T00:00:00Z'), 'UTC'), 0);
  assert.equal(countScheduleStartsToday([{ started_at: 1792609725 }], NaN, 'UTC'), 0);
});
