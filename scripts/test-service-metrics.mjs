import assert from "node:assert/strict";
import test from "node:test";
import {
  mysqlTrend,
  configLines,
  parseSlowQueries,
  nginxCapacity,
  parseWorkerDraft,
} from "../web/src/serviceMetrics.ts";
const a = {
  server_id: "a",
  release_id: "8",
  sample_state: "ready",
  sampled_at: "2026-01-01T00:00:00Z",
  counters: {
    queries: "120",
    uptime: "80",
    slow_queries: "1",
    aborted_connects: "3",
  },
};
const b = {
  ...a,
  sampled_at: "2026-01-01T00:00:05Z",
  counters: {
    queries: "180",
    uptime: "85",
    slow_queries: "2",
    aborted_connects: "4",
  },
};
test("QPS requires contiguous snapshots from the same instance", () => {
  assert.deepEqual(mysqlTrend(a, b), {
    elapsed: 5,
    qps: 12,
    slow: 1,
    aborted: 1,
  });
  for (const patch of [
    { server_id: "b" },
    { release_id: "9" },
    { sample_state: "deferred" },
    { sampled_at: a.sampled_at },
    { sampled_at: "invalid" },
  ])
    assert.equal(mysqlTrend(a, { ...b, ...patch }), undefined);
  for (const patch of [
    { queries: "118" },
    { queries: "1e5" },
    { uptime: "1" },
    { uptime: "200" },
  ])
    assert.equal(
      mysqlTrend(a, { ...b, counters: { ...b.counters, ...patch } }),
      undefined,
    );
});
test("slow query blocks keep multiline statements and omit fragments", () => {
  const row =
    "# Time: today\n# User@Host: local\n# Query_time: 1.234  Lock_time: 0.003 Rows_sent: 2 Rows_examined: 380\nSELECT\n 1;\n";
  const list = parseSlowQueries("partial\n" + row + row);
  assert.equal(list.length, 2);
  assert.deepEqual(list[0], {
    block: row,
    duration: 1.234,
    time: "today",
    lock: 0.003,
    sent: 2,
    examined: 380,
  });
  assert.equal(parseSlowQueries("# Time: today\npartial").length, 0);
});
test("configuration search retains original line numbers", () => {
  assert.deepEqual(
    configLines("# worker\n\n; note\nworker_processes auto;", "WORKER", true),
    [{ line: "worker_processes auto;", n: 4 }],
  );
  assert.equal(configLines("a\nb", "", false).length, 2);
});
test("worker preview admits only bounded worker directives", () => {
  const valid = "worker_processes auto;\nworker_connections 8192;";
  assert.deepEqual(parseWorkerDraft(valid), {
    processes: "auto",
    connections: 8192,
  });
  for (const v of [
    valid + "\nextra;",
    valid.replace("auto", "33"),
    valid.replace("auto", "0"),
    valid.replace("8192", "65537"),
    valid.replace("8192", "15"),
    valid.replace(";", ""),
  ])
    assert.equal(parseWorkerDraft(v), undefined);
  assert.equal(nginxCapacity(8, 4096), 32768);
  assert.equal(nginxCapacity(0, 4096), undefined);
});
