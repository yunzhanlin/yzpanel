import test from 'node:test';
import assert from 'node:assert/strict';
import { createMonitorPoller } from '../web/src/monitorRefresh.ts';

function clock() {
  let now = 0, id = 0;
  const queued = new Map();
  return {
    timers: {
      set(fn, delay) { const key = ++id; queued.set(key, { at: now + delay, fn }); return key; },
      clear(key) { queued.delete(key); },
    },
    advance(ms) {
      const end = now + ms;
      for (;;) {
        const next = [...queued].sort((a, b) => a[1].at - b[1].at)[0];
        if (!next || next[1].at > end) break;
        now = next[1].at; queued.delete(next[0]); next[1].fn();
      }
      now = end;
    },
    get pending() { return queued.size; },
  };
}
const settled = () => new Promise(resolve => setImmediate(resolve));

test('slow reads do not overlap or continually supersede a valid response', async () => {
  const c = clock(); let count = 0, finish;
  const poller = createMonitorPoller(() => { count++; return new Promise(resolve => { finish = resolve; }); }, c.timers);
  poller.setIntervalSeconds(30);
  c.advance(30000); await settled();
  c.advance(300000); await settled();
  assert.equal(count, 1); assert.equal(c.pending, 0);
  finish(); await settled();
  assert.equal(c.pending, 1);
  c.advance(29999); await settled(); assert.equal(count, 1);
  c.advance(1); await settled(); assert.equal(count, 2);
  poller.dispose(); finish(); await settled(); assert.equal(c.pending, 0);
});

test('pausing during a pending read permits its result but stops later polling', async () => {
  const c = clock(); let finish, reads = 0;
  const poller = createMonitorPoller(() => { reads++; return new Promise(resolve => { finish = resolve; }); }, c.timers);
  poller.setIntervalSeconds(15); c.advance(15000); await settled();
  poller.setIntervalSeconds(0); finish(); await settled();
  c.advance(600000); await settled(); assert.equal(reads, 1); assert.equal(c.pending, 0);
  poller.setIntervalSeconds(60); c.advance(59999); await settled(); assert.equal(reads, 1);
  c.advance(1); await settled(); assert.equal(reads, 2);
  poller.dispose(); finish(); await settled(); assert.equal(c.pending, 0);
});

test('interval changes and errors preserve a single schedule; disposal is final', async () => {
  const c = clock(); let reads = 0;
  const poller = createMonitorPoller(async () => { reads++; throw new Error('temporary offline'); }, c.timers);
  poller.setIntervalSeconds(30); c.advance(10000); poller.setIntervalSeconds(60);
  c.advance(59999); await settled(); assert.equal(reads, 0);
  c.advance(1); await settled(); assert.equal(reads, 1); assert.equal(c.pending, 1);
  poller.setIntervalSeconds(15); c.advance(15000); await settled(); assert.equal(reads, 2);
  poller.setIntervalSeconds(-1); assert.equal(c.pending, 1);
  poller.dispose(); poller.setIntervalSeconds(30); c.advance(600000); await settled();
  assert.equal(reads, 2); assert.equal(c.pending, 0);
});
