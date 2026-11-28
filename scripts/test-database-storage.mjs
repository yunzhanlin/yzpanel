import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizeStorage } from '../web/src/databaseStorage.ts';

const row = (bytes) => ({ id: 'db', name: 'db', source: 'MySQL', engine: 'mysql', bytes });
test('stopped or unreadable data cannot be reported as zero', () => {
  assert.deepEqual(summarizeStorage([row(null)], true), { bytes: null, measured: 0, missing: 1, complete: false });
  assert.equal(summarizeStorage([], false).bytes, null);
});
test('a real empty schema and a confirmed empty inventory are valid zeros', () => {
  assert.deepEqual(summarizeStorage([row(0)], true), { bytes: 0, measured: 1, missing: 0, complete: true });
  assert.deepEqual(summarizeStorage([], true), { bytes: 0, measured: 0, missing: 0, complete: true });
});
test('partial coverage preserves the measured value without claiming completeness', () => {
  assert.deepEqual(summarizeStorage([row(16384), row(null)], true), { bytes: 16384, measured: 1, missing: 1, complete: false });
  assert.deepEqual(summarizeStorage([row(0), row(null)], true), { bytes: 0, measured: 1, missing: 1, complete: false });
  assert.equal(summarizeStorage([row(16384)], false).complete, false);
});
