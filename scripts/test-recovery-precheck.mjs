import test from 'node:test';
import assert from 'node:assert/strict';
import { precheckFreshness, precheckCanExecute } from '../web/src/recoveryPrecheck.ts';

const checked = '2026-10-16T00:00:00Z';
test('the server clock distinguishes a fresh result from a cached expired result', () => {
  assert.equal(precheckFreshness(checked, '2026-10-16T00:05:00Z', 0), 'fresh');
  assert.equal(precheckFreshness(checked, '2026-10-16T01:00:00Z', 0), 'expired');
});
test('an open confirmation expires as monotonic time passes', () => {
  const server = '2026-10-16T00:14:59Z';
  assert.equal(precheckCanExecute(true, precheckFreshness(checked, server, 999)), true);
  assert.equal(precheckCanExecute(true, precheckFreshness(checked, server, 1000)), true);
  assert.equal(precheckCanExecute(true, precheckFreshness(checked, server, 1001)), false);
});
test('the same instant in another timezone has the same expiry boundary', () => {
  assert.equal(precheckFreshness('2026-10-16T08:00:00+08:00', '2026-10-16T00:15:00Z', 0), 'fresh');
  assert.equal(precheckFreshness('2026-10-16T08:00:00+08:00', '2026-10-16T00:15:00Z', 1), 'expired');
});
test('future times use the same thirty-second tolerance as the server', () => {
  assert.equal(precheckFreshness(checked, '2026-10-15T23:59:30Z', 0), 'fresh');
  assert.equal(precheckCanExecute(true, precheckFreshness(checked, '2026-10-15T23:59:29Z', 0)), false);
});
test('missing old-version clock data stays unknown and never becomes a claim of freshness', () => {
  for (const server of [undefined, '', 'yesterday'])
    assert.equal(precheckFreshness(checked, server, 0), 'unknown');
  assert.equal(precheckCanExecute(true, 'unknown'), true);
  for (const elapsed of [-1, Infinity, NaN]) assert.equal(precheckFreshness(checked, checked, elapsed), 'unknown');
  assert.equal(precheckFreshness('invalid', checked, 0), 'unknown');
});
test('time alone never grants readiness when target checks did not pass', () => {
  for (const ready of [false, undefined])
    for (const state of ['fresh', 'expired', 'future', 'unknown'])
      assert.equal(precheckCanExecute(ready, state), false);
});
