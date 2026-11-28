import test from 'node:test';
import assert from 'node:assert/strict';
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
