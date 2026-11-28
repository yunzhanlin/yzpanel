import test from 'node:test';
import assert from 'node:assert/strict';
import { historyValue, historySegments, historyArea, nearestHistoryIndex, historyKeyboardIndex, historyMaximum, historyRateScale } from '../web/src/monitorHistory.ts';

const point = (sampled_at, fields = {}) => ({sampled_at, samples: 1, failures: 0, cpu_percent: 25, memory_percent: 36, disk_percent: 28, disk_read_rate: null, disk_write_rate: null, network_rx_rate: null, network_tx_rate: null, load_1: 1, ...fields});

test('missing byte capacity stays unknown while a measured zero is valid', () => {
  assert.equal(historyValue(point(0), 'memory_used'), null);
  assert.equal(historyValue(point(0, {memory_used: null}), 'memory_used'), null);
  assert.equal(historyValue(point(0, {memory_available: 0}), 'memory_available'), 0);
  assert.deepEqual(historySegments([point(0), point(15)], 'memory_used', 16e9), []);
});
test('used and available byte values share a total capacity scale', () => {
  const points = [point(0, {memory_used: 4e9, memory_available: 12e9, memory_total: 16e9}), point(15, {memory_used: 8e9, memory_available: 8e9, memory_total: 16e9})];
  const scale = historyMaximum(points, ['memory_total', 'memory_used', 'memory_available'], 1e9);
  assert.equal(scale, 16e9);
  assert.deepEqual(historySegments(points, 'memory_used', scale), ['0,120 760,80']);
  assert.deepEqual(historySegments(points, 'memory_available', scale), ['0,40 760,80']);
});
test('failed samples and missing intervals break lines and fills', () => {
  const points = [point(0), point(15), point(30, {failures: 1}), point(45), point(60), point(150), point(165)];
  const lines = historySegments(points, 'cpu_percent', 100);
  assert.equal(lines.length, 3);
  assert.ok(lines.every(line => line.split(' ').length === 2));
  assert.ok(lines.every(line => historyArea(line)?.endsWith(' Z')));
});
test('a lone valid observation is never turned into an interpolated area', () => {
  const lines = historySegments([point(0), point(15, {cpu_percent: null}), point(30)], 'cpu_percent', 100);
  assert.equal(lines.length, 2);
  assert.ok(lines.every(line => historyArea(line) === null));
});
test('failed buckets cannot supply apparently valid capacities', () => {
  const failed = point(0, {failures: 1, memory_total: 1e15});
  assert.equal(historyValue(failed, 'memory_total'), null);
  assert.equal(historyMaximum([failed], ['memory_total'], 1e9), 1e9);
});
test('pointer selection follows actual timestamps across irregular samples', () => {
  const points = [point(0), point(15), point(90), point(100)];
  assert.equal(nearestHistoryIndex(points, .75), 2);
  assert.equal(nearestHistoryIndex(points, -1), 0);
  assert.equal(nearestHistoryIndex(points, 2), 3);
  assert.equal(nearestHistoryIndex([], .5), null);
});
test('keyboard reaches first and last observations and closes readout', () => {
  assert.equal(historyKeyboardIndex('ArrowLeft', null, 4), 2);
  assert.equal(historyKeyboardIndex('ArrowLeft', 0, 4), 0);
  assert.equal(historyKeyboardIndex('ArrowRight', 3, 4), 3);
  assert.equal(historyKeyboardIndex('Home', 2, 4), 0);
  assert.equal(historyKeyboardIndex('End', 0, 4), 3);
  assert.equal(historyKeyboardIndex('Escape', 2, 4), null);
  assert.equal(historyKeyboardIndex('End', null, 0), null);
});
test('rate axes cover measured peaks and have four equal useful steps', () => {
  for (const maximum of [1, 40, 1250, 71e6, 111e6, 1e12]) {
    const scale = historyRateScale(maximum);
    assert.ok(Number.isFinite(scale) && scale >= maximum);
    assert.ok(scale / maximum <= 2);
  }
  assert.equal(historyRateScale(111e6), 120e6);
});
test('malformed and non-finite values never enter geometry', () => {
  for (const value of [Infinity, NaN, -1, undefined]) assert.equal(historyValue(point(0, {cpu_percent: value}), 'cpu_percent'), null);
  assert.deepEqual(historySegments([point(0), point(15)], 'cpu_percent', 0), []);
});
