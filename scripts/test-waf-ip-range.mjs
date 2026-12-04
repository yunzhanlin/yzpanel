import assert from 'node:assert/strict';
import test from 'node:test';
import { wafIPRange } from '../web/src/wafIPRange.ts';

test('inclusive IPv4 ranges use only the necessary aligned networks', () => {
  assert.deepEqual(wafIPRange('192.0.2.5', '192.0.2.14'), [
    '192.0.2.5/32', '192.0.2.6/31', '192.0.2.8/30', '192.0.2.12/31', '192.0.2.14/32',
  ]);
  assert.deepEqual(wafIPRange('192.0.2.32', '192.0.2.63'), ['192.0.2.32/27']);
  assert.deepEqual(wafIPRange('255.255.255.255', '255.255.255.255'), ['255.255.255.255/32']);
  assert.deepEqual(wafIPRange('0.0.0.0', '255.255.255.255'), ['0.0.0.0/0']);
});

test('IPv6 endpoints remain exact across a group boundary', () => {
  assert.deepEqual(wafIPRange('2001:DB8::FFFE', '2001:db8::1:3'), [
    '2001:db8::fffe/127', '2001:db8::1:0/126',
  ]);
  assert.deepEqual(wafIPRange('ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'), [
    'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128',
  ]);
});

test('malformed, reversed, mixed, scoped and IPv4-mapped ranges are refused', () => {
  for (const [start, end] of [
    ['192.0.2.03','192.0.2.10'], ['192.0.2.10','192.0.2.1'], ['192.0.2.1','2001:db8::1'],
    ['192.0.2.1/24','192.0.2.255'], ['example.test','192.0.2.1'], ['2001:::1','2001:db8::1'],
    ['fe80::1%eth0','fe80::2'], ['::ffff:192.0.2.1','::ffff:192.0.2.7'], ['::fffe:ffff:ffff','::1:0:0:1'],
  ]) assert.throws(() => wafIPRange(start,end), { name: 'Error' });
});
