import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import ts from '../web/node_modules/typescript/lib/typescript.js';
import { createInventoryRefreshGate, inventoryJobFinished } from '../web/src/appRefresh.ts';

test('summary ticks avoid repeated native inspections until the completed-read interval expires', () => {
  const gate = createInventoryRefreshGate();
  assert.equal(gate.due(0), true);
  gate.finish(3200, true);
  for (let now = 5000; now < 63200; now += 5000) assert.equal(gate.due(now), false);
  assert.equal(gate.due(63200), true);
});

test('failed inventory retries sooner; a new identity or backward clock requires a fresh read', () => {
  const gate = createInventoryRefreshGate();
  gate.finish(100000, false);
  assert.equal(gate.due(114999), false);
  assert.equal(gate.due(115000), true);
  gate.finish(116000, true);
  assert.equal(gate.due(115999), true);
  assert.equal(gate.due(116001), false);
  gate.reset();
  assert.equal(gate.due(116002), true);
});

test('completed jobs invalidate inventory without turning build progress into repeated inspections', () => {
  const previous = [{ id: 'install', state: 'running' }, { id: 'old', state: 'succeeded' }];
  assert.equal(inventoryJobFinished([], previous), false);
  assert.equal(inventoryJobFinished(previous, previous), false);
  assert.equal(inventoryJobFinished(previous, [{ id: 'install', state: 'running', updated_at: 'new progress' }, previous[1]]), false);
  for (const state of ['succeeded', 'failed', 'needs_attention']) {
    assert.equal(inventoryJobFinished(previous, [{ id: 'install', state }, previous[1]]), true);
  }
  assert.equal(inventoryJobFinished(previous, [...previous, { id: 'quick', state: 'succeeded' }]), true);
  assert.equal(inventoryJobFinished(previous, [previous[1]]), true);
  assert.equal(inventoryJobFinished([previous[1]], [...previous, { id: 'new', state: 'queued' }]), false);
});

// Execute the actual drawer handler. A terminal job first read by the drawer
// must refresh inventory even though the next poll sees that same terminal job.
const app = fs.readFileSync(new URL('../web/src/App.vue', import.meta.url), 'utf8');
const revealSource = app.slice(app.indexOf('async function revealJob('), app.indexOf('\nfunction openJob(', app.indexOf('async function revealJob(')));
const revealCode = ts.transpileModule(revealSource, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText;
test('actual job drawer refreshes a fast install first observed terminal before the next inventory tick', async () => {
  for (const state of ['succeeded', 'failed', 'needs_attention']) {
    const old = [{ id: 'old', state: 'succeeded' }], next = [...old, { id: 'short-install', state }];
    const reads = [], opened = [];
    let resets = 0, refreshes = 0;
    const b = { accessEpoch: 1, csrf: { value: 'test-session' }, user: { value: 'test-user' }, jobs: { value: old },
      api: async path => { reads.push(path); return next; }, inventoryJobFinished,
      inventoryRefreshGate: { reset: () => resets++ }, refresh: () => { refreshes++; assert.equal(b.jobs.value, next); },
      openJob: job => opened.push(job),
    };
    const reveal = new Function(...Object.keys(b), revealCode + ';return revealJob;')(...Object.values(b));
    await reveal('short-install');
    assert.deepEqual(reads, ['/jobs']); assert.deepEqual(opened, [next[1]]);
    assert.equal(resets, 1); assert.equal(refreshes, 1);
    assert.equal(inventoryJobFinished(b.jobs.value, next), false);
  }
});
test('actual job drawer leaves a long build alone and discards reads after an account change', async () => {
  for (const changed of [false, true]) {
    const job = { id: 'build', state: 'running' }, jobs = { value: [{...job}] }, user = { value: 'test-user' };
    let opened = 0;
    const b = { accessEpoch: 1, csrf: { value: 'test-session' }, user, jobs,
      api: async () => { if (changed) user.value = ''; return [job]; }, inventoryJobFinished,
      inventoryRefreshGate: { reset: () => assert.fail('no completed install') }, refresh: () => assert.fail('no extra inventory'),
      openJob: () => opened++,
    };
    const reveal = new Function(...Object.keys(b), revealCode + ';return revealJob;')(...Object.values(b));
    await reveal('build'); assert.equal(opened, changed ? 0 : 1);
  }
});
