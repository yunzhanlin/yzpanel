import test from "node:test";
import assert from "node:assert/strict";
import {
  fpmPlan,
  fpmError,
  mysqlHealth,
} from "../web/src/runtimeParameters.ts";
test("FPM plans honor the site budget and process cap", () => {
  for (const [budget, memory, expected] of [
    [256, 256, 1],
    [512, 128, 4],
    [1024, 192, 5],
    [16384, 32, 32],
  ]) {
    const plan = fpmPlan(budget, memory);
    assert.equal(plan.max_children, expected);
    assert.equal(fpmError({ ...plan, max_requests: 500 }), "");
  }
  assert.equal(fpmPlan(256, 512), undefined);
  assert.equal(fpmPlan(256, 0), undefined);
});
test("FPM validation guards ordering and retired controls", () => {
  const base = { ...fpmPlan(1024, 128), max_requests: 500 };
  assert(fpmError({ ...base, max_children: 0 }));
  assert(fpmError({ ...base, max_requests: 10001 }));
  assert(fpmError({ ...base, process_manager: "ondemand" }));
  assert(
    fpmError({
      ...base,
      dynamic_spare: { ...base.dynamic_spare, start_servers: 6 },
    }),
  );
});
test("ratios use real counters only and distinguish unavailable from zero", () => {
  const rows = mysqlHealth({
    connections: "100",
    threads_created: "2",
    key_reads: "0",
    key_read_requests: "0",
    innodb_buffer_pool_reads: "0",
    innodb_buffer_pool_read_requests: "14",
    created_tmp_disk_tables: "1",
    created_tmp_tables: "8",
  });
  assert.deepEqual(
    rows.map((x) => x.value),
    ["98.00%", "—", "100.00%", "12.50%"],
  );
  assert(
    mysqlHealth({ connections: "1", threads_created: "3" }).every(
      (x) => x.value === "—",
    ),
  );
});
