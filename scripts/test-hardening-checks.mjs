import test from 'node:test';
import assert from 'node:assert/strict';
import { presentHardeningCheck } from '../web/src/hardeningChecks.ts';

const row = (extra = {}) => ({ key: 'net.ipv4.conf.all.accept_redirects', expected: '0', actual: '0', state: 'match', ...extra });
test('read-only presentation retains an actual zero and a real mismatch', () => {
  assert.deepEqual(presentHardeningCheck(row()), { actual: '0', expected: '0', label: '匹配', type: 'success' });
  assert.deepEqual(presentHardeningCheck(row({ actual: '1', state: 'mismatch' })), { actual: '1', expected: '0', label: '偏差', type: 'warning' });
});
test('unknown, legacy, invalid or missing readings never become matching zeros', () => {
  for (const actual of [undefined, null, '', 'NaN', 'Infinity', '-1', '4294967296', 'private unexpected output']) {
    const shown = presentHardeningCheck(row({ actual }));
    assert.equal(shown.label, '未知');
    assert.equal(shown.actual, '—');
    assert.notEqual(shown.type, 'success');
  }
  assert.equal(presentHardeningCheck(row({ state: 'unknown' })).actual, '—');
  assert.equal(presentHardeningCheck(row({ state: 'future-state' })).label, '未知');
});
test('failed commands hide any output and inconsistent results never claim a match', () => {
  assert.deepEqual(presentHardeningCheck(row({ state: 'read_error' })), { actual: '—', expected: '0', label: '读取失败', type: 'danger' });
  assert.equal(presentHardeningCheck(row({ actual: '1' })).label, '未知');
  assert.equal(presentHardeningCheck(row({ state: 'mismatch' })).label, '未知');
  assert.equal(presentHardeningCheck(row({ expected: undefined })).expected, '—');
});
