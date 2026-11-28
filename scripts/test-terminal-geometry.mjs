import test from 'node:test';
import assert from 'node:assert/strict';
import { createTerminalResizeQueue, terminalSize } from '../web/src/terminalGeometry.ts';

function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

test('the visible grid and PTY use the same protocol bounds, including narrow and fullscreen views', () => {
  assert.deepEqual(terminalSize(29, 8), { cols: 40, rows: 10 });
  assert.deepEqual(terminalSize(160, 42), { cols: 160, rows: 42 });
  assert.deepEqual(terminalSize(900, 800), { cols: 400, rows: 200 });
  assert.deepEqual(terminalSize(NaN, Infinity), { cols: 100, rows: 32 });
  assert.deepEqual(terminalSize(51.9, 28.9), { cols: 51, rows: 28 });
});

test('a slow resize finishes before the newest viewport; intermediate queued sizes are discarded', async () => {
  const queue = createTerminalResizeQueue(), gate = deferred(), calls = [];
  const first = queue.send(async () => { calls.push('first-start'); await gate.promise; calls.push('first-end'); }, () => true);
  await Promise.resolve();
  const middle = queue.send(async () => { calls.push('obsolete-middle'); }, () => true);
  const last = queue.send(async () => { calls.push('last'); }, () => true);
  assert.deepEqual(calls, ['first-start']);
  gate.resolve();
  await Promise.all([first, middle, last, queue.idle()]);
  assert.deepEqual(calls, ['first-start', 'first-end', 'last']);
});

test('leaving or replacing a session prevents its queued resize from using a later session', async () => {
  const queue = createTerminalResizeQueue(), gate = deferred(), calls = [];
  let generation = 1;
  const first = queue.send(() => gate.promise, () => true);
  await Promise.resolve();
  const old = queue.send(async () => { calls.push('old'); }, () => generation === 1);
  generation = 2;
  gate.resolve();
  await Promise.all([first, old]);
  assert.deepEqual(calls, []);
  await queue.send(async () => { calls.push('new'); }, () => generation === 2);
  assert.deepEqual(calls, ['new']);
});

test('a failed resize remains observable to its caller without poisoning the next viewport', async () => {
  const queue = createTerminalResizeQueue(), calls = [];
  await assert.rejects(queue.send(async () => { throw new Error('transport unavailable'); }, () => true), /transport unavailable/);
  await queue.send(async () => { calls.push('recovered'); }, () => true);
  await queue.idle();
  assert.deepEqual(calls, ['recovered']);
});
