import assert from "node:assert/strict";
import { test } from "node:test";
import { inventoryReadStatus, combinedInventoryStatus, inventoryCount, inventoryEmptyText } from "../web/src/databaseReadState.ts";

test("an initial read never reports zero or an empty database", () => {
  for (const loading of [false, true]) {
    const state = inventoryReadStatus(false, false, loading);
    assert.equal(inventoryCount(state, 0), "—");
    assert.match(inventoryEmptyText(state, "数据库列表", "暂无数据库"), /正在读取/);
  }
});
test("failed reads with zero or cached rows cannot become a confirmed empty result", () => {
  const state = inventoryReadStatus(false, true, false);
  for (const count of [0, 4]) assert.equal(inventoryCount(state, count), "—");
  assert.match(inventoryEmptyText(state, "数据库列表", "暂无数据库"), /暂不可读取/);
});
test("a successful empty inventory is a valid zero", () => {
  const state = inventoryReadStatus(true, true, false);
  assert.equal(inventoryCount(state, 0), "0");
  assert.equal(inventoryEmptyText(state, "数据库列表", "暂无数据库"), "暂无数据库");
});
test("a failed Redis source does not erase known MySQL data or assert a total", () => {
  const mysql = inventoryReadStatus(true, true, false);
  const redis = inventoryReadStatus(false, true, false);
  assert.equal(inventoryCount(mysql, 4), "4");
  assert.equal(inventoryCount(redis, 0), "—");
  assert.equal(inventoryCount(combinedInventoryStatus([mysql, redis]), 4), "—");
});
test("both sources must finish successfully before ratios and totals are known", () => {
  for (const pending of ["pending", "unavailable"]) {
    assert.notEqual(combinedInventoryStatus(["ready", pending]), "ready");
    assert.notEqual(combinedInventoryStatus([pending, "ready"]), "ready");
  }
  assert.equal(combinedInventoryStatus(["ready", "ready"]), "ready");
});
test("a retry is pending until it succeeds, while already verified source data remains usable", () => {
  assert.equal(inventoryReadStatus(false, true, true), "pending");
  assert.equal(inventoryReadStatus(true, true, true), "ready");
});
