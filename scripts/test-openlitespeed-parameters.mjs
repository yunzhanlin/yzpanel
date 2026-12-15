import {test} from 'node:test';
import assert from 'node:assert/strict';
import {openLiteSpeedParameters as read} from '../web/src/openLiteSpeedParameters.ts';

test('read global tuning and error log settings without site or access overrides', () => {
  const rows = read('errorlog logs/error.log {\nrollingSize 10M\n}\naccessLog logs/access.log {\nrollingSize 1M\n}\ntuning{\nenableGzipCompress 0\nconnTimeout 300 # seconds\n}\nvirtualhost test {\ntuning {\nconnTimeout 10\n}\n}');
  assert.equal(rows.length,7);
  assert.equal(rows[0].value,'0');
  assert.equal(rows[2].value,'10M');
  assert.equal(rows[5].value,'300');
  assert.equal(rows[6].value,'未显式配置');
});
test('ambiguous values and broken scopes stay unknown', () => {
  assert.equal(read('tuning {\nconnTimeout 30\nconnTimeout 40\n}')[5].value,'待核对');
  assert.equal(read('tuning {\nconnTimeout xxx\n}')[5].value,'待核对');
  assert.equal(read('tuning {\nconnTimeout 30')[5].value,'待核对');
});
