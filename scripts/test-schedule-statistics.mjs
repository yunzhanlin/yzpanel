import test from 'node:test';
import assert from 'node:assert/strict';
import { checkedScheduleStatistics, scheduleStatisticsPath, statisticsCalendarDate, calendarDateOffset } from '../web/src/scheduleStatistics.ts';

const query = { period: 'custom', timezone: 'Asia/Shanghai', from: '2026-10-01', to: '2026-10-02' };
const valid = { period: 'custom', timezone: 'Asia/Shanghai', from: 1790784000, to_exclusive: 1790956800, as_of: 1792000000, total: 211, succeeded: 196, failed: 11, skipped: 4, today_started: 700, failed_last_7_days: 20 };

test('statistics request keeps calendar scope and timezone separate from the bounded recent log', () => {
  const path = new URL(scheduleStatisticsPath(query), 'http://fixture.invalid');
  assert.equal(path.pathname, '/schedules/statistics');
  assert.equal(path.searchParams.get('timezone'), 'Asia/Shanghai');
  assert.equal(path.searchParams.get('from'), '2026-10-01');
  assert.equal(path.searchParams.get('to'), '2026-10-02');
  assert.equal(path.searchParams.has('limit'), false);
  const recent = new URL(scheduleStatisticsPath({ ...query, period: '7' }), 'http://fixture.invalid');
  assert.equal(recent.searchParams.get('period'), '7');
  assert.equal(recent.searchParams.has('from'), false);
  assert.equal(recent.searchParams.has('to'), false);
});
test('complete historical totals allow today to exceed the selected older window', () => {
  assert.equal(checkedScheduleStatistics(valid, query).total, 211);
  assert.equal(checkedScheduleStatistics(valid, query).today_started, 700);
});
test('partial, malformed and foreign-scope reads cannot masquerade as zero or successful totals', () => {
  for (const change of [{ period: '30' }, { timezone: 'UTC' }, { total: 210 }, { failed: -1 }, { total: NaN }, { succeeded: Infinity }, { skipped: 4.5 }, { today_started: undefined }, { failed_last_7_days: -2 }, { from: null }, { to_exclusive: 0 }, { as_of: 0 }]) {
    assert.throws(() => checkedScheduleStatistics({ ...valid, ...change }, query));
  }
  assert.throws(() => checkedScheduleStatistics({}, query));
  assert.throws(() => checkedScheduleStatistics(null, query));
});
test('calendar defaults follow the selected display timezone across midnight and leap dates', () => {
  const midnight = Date.parse('2026-12-31T16:00:01Z');
  assert.equal(statisticsCalendarDate(midnight, 'Asia/Shanghai'), '2027-01-01');
  assert.equal(statisticsCalendarDate(midnight, 'UTC'), '2026-12-31');
  assert.equal(calendarDateOffset('2020-03-01', -1), '2020-02-29');
  assert.equal(calendarDateOffset('2020-11-02', -1), '2020-11-01');
});
