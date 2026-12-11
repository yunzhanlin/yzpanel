import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import ts from "typescript";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";

const appKey = "yzpanel";
const adminToken = "local-test-token";
const now = Math.floor(Date.now() / 1000);
const first = {
  instance_id: "550e8400-e29b-41d4-a716-446655440000",
  event: "install",
  version: "v1.0.3",
  prev_version: "",
  os: "ubuntu",
  os_version: "22.04",
  arch: "amd64",
  install_method: "github_release",
  timestamp: now,
};

test("report and stats on D1, including concurrent duplicates and stale delivery", async t => {
  const code = await readFile(new URL("../src/index.ts", import.meta.url), "utf8");
  const schema = await readFile(new URL("../schema.sql", import.meta.url), "utf8");
  const { outputText } = ts.transpileModule(code, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
  });
  const worker = new Miniflare(convertV4MiniflareOptions({
    modules: [{ type: "ESModule", path: "index.js", contents: outputText }],
    compatibilityDate: "2026-12-11",
    bindings: { TELEMETRY_KEY: appKey, ADMIN_STATS_TOKEN: adminToken },
    d1Databases: ["DB"],
    ratelimits: { REPORT_LIMIT: { namespace_id: "91721", simple: { limit: 40, period: 60 } } },
  }));
  t.after(() => worker.dispose());
  const db = await worker.getD1Database("DB");
  await db.batch(schema.split(";").map(sql => sql.trim()).filter(Boolean).map(sql => db.prepare(sql)));
  const dispatch = (path, init) => worker.dispatchFetch("https://telemetry.example" + path, init);
  const report = (value, init = {}) => dispatch("/api/v1/report", {
    method: "POST",
    body: JSON.stringify(value),
    ...init,
    headers: { "Content-Type": "application/json", "X-Telemetry-Key": appKey, ...init.headers },
  });
  const stats = async () => {
    const res = await dispatch("/api/v1/stats", { headers: { Authorization: "Bearer " + adminToken } });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    return res.json();
  };

  assert.equal((await dispatch("/health")).status, 200);
  assert.equal((await dispatch("/api/v1/report")).status, 405);
  assert.equal((await dispatch("/api/v1/stats")).status, 401);
  assert.equal((await report(first, { headers: { "X-Telemetry-Key": "wrong" } })).status, 403);
  assert.equal((await report(first, { headers: { "Content-Type": "text/plain" } })).status, 415);
  assert.equal((await report({ ...first, instance_id: "wrong" })).status, 400);
  assert.equal((await report({ ...first, event: "unexpected" })).status, 400);
  assert.equal((await report(first, { body: " ".repeat(4097) })).status, 413);
  const oversized = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(3000));
      controller.enqueue(new Uint8Array(1500));
      controller.close();
    },
  });
  assert.equal((await report(first, { body: oversized, duplex: "half" })).status, 413);

  let snapshot = await stats();
  assert.equal(snapshot.total_instances, 0);
  assert.equal(snapshot.daily_trend.length, 30);
  assert.ok(snapshot.daily_trend.every(day => day.new_installs === 0 && day.active_instances === 0));

  const duplicatedInstall = { ...first, instance_id: first.instance_id.toUpperCase() };
  const installs = await Promise.all([first, first, duplicatedInstall, first].map(value => report(value)));
  assert.ok(installs.every(res => res.status === 204 && res.body === null));

  const upgrade = {
    ...first, event: "upgrade", version: "v1.0.4", prev_version: "v1.0.3", timestamp: now + 1,
  };
  const upgrades = await Promise.all([upgrade, upgrade, upgrade].map(value => report(value)));
  assert.ok(upgrades.every(res => res.status === 204));
  assert.equal((await report(first, { cf: { country: "JP" } })).status, 204);

  snapshot = await stats();
  assert.equal(snapshot.total_instances, 1);
  assert.equal(snapshot.active_7d, 1);
  assert.equal(snapshot.active_30d, 1);
  assert.equal(snapshot.today_new_installs, 1);
  assert.deepEqual(snapshot.version_distribution, [{ version: "v1.0.4", count: 1, percentage: 100 }]);
  assert.deepEqual(snapshot.os_distribution, [{ os: "ubuntu", count: 1, percentage: 100 }]);
  assert.deepEqual(snapshot.arch_distribution, [{ arch: "amd64", count: 1, percentage: 100 }]);
  const [today] = snapshot.daily_trend.slice(-1);
  assert.deepEqual(today, { stat_date: today.stat_date, new_installs: 1, upgrades: 1, active_instances: 1 });
  const instance = await db.prepare("SELECT * FROM instances").first();
  assert.equal(instance.first_version, "v1.0.3");
  assert.equal(instance.current_version, "v1.0.4");
  assert.equal(instance.install_count, 1);
  assert.equal(instance.country, "JP");
  assert.deepEqual(snapshot.country_distribution, [{ country: instance.country, count: 1, percentage: 100 }]);

  // Move the fixture's last activity and daily totals to yesterday to exercise the UTC boundary.
  await db.batch([
    db.prepare("UPDATE instances SET last_seen_at = unixepoch('now', 'start of day', '-1 second')"),
    db.prepare("UPDATE daily_stats SET stat_date = date(stat_date, '-1 day')"),
  ]);
  const heartbeat = { ...upgrade, event: "heartbeat", timestamp: now + 2, prev_version: "" };
  const heartbeats = await Promise.all([heartbeat, heartbeat].map(value => report(value)));
  assert.ok(heartbeats.every(res => res.status === 204));
  snapshot = await stats();
  assert.equal(snapshot.today_new_installs, 0);
  assert.deepEqual(snapshot.daily_trend.at(-1), {
    stat_date: today.stat_date, new_installs: 0, upgrades: 0, active_instances: 1,
  });
  assert.equal(snapshot.daily_trend.at(-2).new_installs, 1);

  // A failed instance write leaves the daily aggregates untouched.
  await db.prepare(`CREATE TRIGGER reject_insert BEFORE INSERT ON instances
    WHEN NEW.instance_id <> '${first.instance_id}'
    BEGIN SELECT RAISE(ABORT, 'fixture not accepted'); END`).run();
  assert.equal((await report({ ...first, instance_id: crypto.randomUUID() })).status, 503);
  snapshot = await stats();
  assert.equal(snapshot.total_instances, 1);
  assert.equal(snapshot.today_new_installs, 0);

  await db.prepare("UPDATE instances SET last_seen_at = unixepoch('now', '-8 days')").run();
  snapshot = await stats();
  assert.equal(snapshot.active_7d, 0);
  assert.equal(snapshot.active_30d, 1);

  let limited;
  for (let i = 0; i < 45; i++) {
    limited = await report(first, { headers: { "X-Telemetry-Key": "wrong" } });
    if (limited.status === 429) break;
  }
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get("Retry-After"), "60");
});
