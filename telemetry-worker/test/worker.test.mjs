import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import ts from "typescript";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";

const appKey = "yzpanel";
const adminToken = "local-test-token";
const loginPassword = "local-dashboard-password";
const origin = "https://telemetry.example";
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

async function startWorker(t) {
  const schema = await readFile(new URL("../schema.sql", import.meta.url), "utf8");
  const modules = await Promise.all(["index", "dashboard", "network", "stats"].map(async name => {
    const code = await readFile(new URL(`../src/${name}.ts`, import.meta.url), "utf8");
    const { outputText } = ts.transpileModule(code, {
      compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
    });
    return { type: "ESModule", path: `${name}.js`, contents: outputText };
  }));
  const worker = new Miniflare(convertV4MiniflareOptions({
    modules,
    compatibilityDate: "2026-12-11",
    bindings: { TELEMETRY_KEY: appKey, ADMIN_STATS_TOKEN: adminToken, DASHBOARD_LOGIN_PASSWORD: loginPassword, INSTANCE_IP_KEY: "e1".repeat(32) },
    d1Databases: ["DB"],
    ratelimits: {
      REPORT_LIMIT: { namespace_id: "91721", simple: { limit: 40, period: 60 } },
      LOGIN_LIMIT: { namespace_id: "91722", simple: { limit: 8, period: 60 } },
    },
  }));
  t.after(() => worker.dispose());
  const db = await worker.getD1Database("DB");
  await db.batch(schema.split(";").map(sql => sql.trim()).filter(Boolean).map(sql => db.prepare(sql)));
  return { db, dispatch: (path, init) => worker.dispatchFetch(origin + path, init) };
}

test("report and stats on D1, including concurrent duplicates and stale delivery", async t => {
  const { db, dispatch } = await startWorker(t);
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

test("dashboard requires login, limits attempts, uses secure expiring sessions and revokes on logout", async t => {
  const { db, dispatch } = await startWorker(t);
  const login = (password, from = origin) => dispatch("/login", {
    method: "POST", redirect: "manual",
    headers: { Origin: from, "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ password }).toString(),
  });
  const home = cookie => dispatch("/", { headers: { Cookie: cookie } });

  const publicHome = await dispatch("/");
  assert.equal(publicHome.status, 200);
  assert.equal(publicHome.headers.get("Cache-Control"), "no-store");
  assert.equal(publicHome.headers.get("Referrer-Policy"), "same-origin");
  assert.match(publicHome.headers.get("Content-Security-Policy"), /frame-ancestors 'none'/);
  const loginHtml = await publicHome.text();
  assert.match(loginHtml, /登录统计报表/);
  assert.doesNotMatch(loginHtml, /版本分布|近 30 天趋势/);

  assert.equal((await login(loginPassword, "https://other.example")).status, 403);
  assert.equal((await login(adminToken)).status, 401);
  const rejected = await login("wrong");
  assert.equal(rejected.status, 401);
  assert.equal(rejected.headers.get("Set-Cookie"), null);

  const signedIn = await login(loginPassword);
  assert.equal(signedIn.status, 303);
  assert.equal(signedIn.headers.get("Location"), "/");
  const sessionCookie = signedIn.headers.get("Set-Cookie");
  assert.match(sessionCookie, /^__Host-yzpanel-stats=[a-f0-9]{64}; Path=\/; Max-Age=28800; Secure; HttpOnly; SameSite=Lax$/);
  const session = sessionCookie.split(";", 1)[0];
  const stored = await db.prepare("SELECT session_hash FROM dashboard_sessions").first();
  assert.notEqual(stored.session_hash, session.split("=")[1]);

  const installed = await dispatch("/api/v1/report", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Telemetry-Key": appKey, "CF-Connecting-IP": "198.51.100.41" },
    body: JSON.stringify(first),
    cf: { country: "HK" },
  });
  assert.equal(installed.status, 204);
  const panel = await home(session);
  assert.equal(panel.status, 200);
  const dashboard = await panel.text();
  for (const label of ["总安装数", "今日新增", "近 7 天活跃", "近 30 天活跃", "版本分布", "地区分布", "最近上报实例", "近 30 天趋势", "v1.0.3"]) {
    assert.ok(dashboard.includes(label), label);
  }
  assert.match(dashboard, /<h2>总安装数<\/h2><strong>1<\/strong>/);
  assert.match(dashboard, /<table class="countries">[\s\S]*?香港[^<]*（HK）/);
  assert.match(dashboard, /<table class="instances">[\s\S]*?550e8400…0000[\s\S]*?香港[^<]*（HK）/);
  assert.ok(!dashboard.includes(first.instance_id), "only the shortened instance label should be displayed");
  assert.match(dashboard, /class="instance-ip"[^>]*>198\.51\.100\.41<\/span>/);
  const storedIP = await db.prepare("SELECT encrypted_ip FROM instance_network WHERE instance_id = ?")
    .bind(first.instance_id).first();
  assert.ok(storedIP.encrypted_ip && !storedIP.encrypted_ip.includes("198.51.100.41"));
  const publicStats = await dispatch("/api/v1/stats", { headers: { Authorization: "Bearer " + adminToken } });
  assert.doesNotMatch(await publicStats.text(), /198\.51\.100\.41/);

  const seenAgain = await dispatch("/api/v1/report", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Telemetry-Key": appKey, "CF-Connecting-IP": "2001:0DB8:0000::25" },
    body: JSON.stringify({ ...first, event: "heartbeat", timestamp: now + 1 }),
    cf: { country: "HK" },
  });
  assert.equal(seenAgain.status, 204);
  const refreshed = await (await home(session)).text();
  assert.match(refreshed, /class="instance-ip"[^>]*>2001:db8::25<\/span>/);
  assert.doesNotMatch(refreshed, /198\.51\.100\.41/);
  assert.equal((await db.prepare("SELECT count(*) AS n FROM instance_network").first()).n, 1);
  assert.equal((dashboard.match(/<th scope="row">[0-9]{4}-[0-9]{2}-[0-9]{2}<\/th>/g) || []).length, 30);
  assert.equal((await dispatch("/api/v1/stats", { headers: { Cookie: session } })).status, 401);
  assert.match(await (await home("__Host-yzpanel-stats=" + "f".repeat(64))).text(), /登录统计报表/);

  const logout = from => dispatch("/logout", {
    method: "POST", redirect: "manual", headers: { Cookie: session, Origin: from },
  });
  assert.equal((await logout("https://other.example")).status, 403);
  assert.match(await (await home(session)).text(), /安装与活跃统计/);
  const signedOut = await logout(origin);
  assert.equal(signedOut.status, 303);
  assert.match(signedOut.headers.get("Set-Cookie"), /Max-Age=0/);
  assert.match(await (await home(session)).text(), /登录统计报表/);
  assert.equal((await db.prepare("SELECT count(*) AS n FROM dashboard_sessions").first()).n, 0);

  const expired = (await login(loginPassword)).headers.get("Set-Cookie").split(";", 1)[0];
  await db.prepare("UPDATE dashboard_sessions SET expires_at = 0").run();
  assert.match(await (await home(expired)).text(), /登录统计报表/);

  let limited;
  for (let i = 0; i < 10; i++) {
    limited = await login("wrong");
    if (limited.status === 429) break;
  }
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get("Retry-After"), "60");
});
