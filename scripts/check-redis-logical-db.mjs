#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import { execFileSync } from "node:child_process";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const dev = process.env.PANEL_DEV_HOME || "/Volumes/MacSSD/MacData/PanelDev";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || dev + "/private/x86-access.json", "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
let context, page, id = "", name = "", csrf = "", stage = "login";
try {
  context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const headers = { Origin: origin };
  const login = await context.request.post(base + "/api/login", { headers, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  csrf = (await login.json()).csrf;
  const before = await context.request.get(base + "/api/redis/instances", { headers });
  if (!before.ok()) throw new Error(`instances ${before.status()}`);
  const used = new Set((await before.json()).instances.map(item => item.port));
  let port = 16379;
  while (used.has(port)) port++;
  name = "redis-acceptance-" + Date.now().toString(36);
  stage = "create instance";
  const created = await context.request.post(base + "/api/redis/instances", { headers: { ...headers, "X-CSRF-Token": csrf }, data: { name, release_id: "redis-8.2.10", port, max_memory_mb: 64 } });
  if (created.status() !== 201) throw new Error(`create ${created.status()}`);
  id = (await created.json()).id;
  if (!id) throw new Error("missing instance id");
  stage = "seed key";
  const cli = "/opt/panel/runtimes/redis/8.2.10/bin/redis-cli";
  execFileSync(dev + "/tools/lima/bin/limactl", ["shell", "panel-install-x86", "bash", "-lc", `${cli} -h 127.0.0.1 -p ${port} -n 2 SET panel-acceptance:key value`], { env: { ...process.env, LIMA_HOME: dev + "/lima" }, stdio: ["ignore", "pipe", "pipe"], timeout: 10000 });
  stage = "read keyspace";
  const inspected = await context.request.get(base + "/api/redis/instances", { headers });
  if (!inspected.ok()) throw new Error(`inspect ${inspected.status()}`);
  const instance = (await inspected.json()).instances.find(item => item.id === id);
  if (!instance || instance.status !== "running" || !instance.logical_dbs.some(db => db.index === 0) || !instance.logical_dbs.some(db => db.index === 2 && db.keys === 1)) throw new Error("real db2 key count missing");
  stage = "browser";
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "数据库", exact: true }).click();
  await page.locator(".database-toolbar-controls .el-select").first().click();
  await page.getByRole("option", { name: "Redis" }).click();
  const row = page.locator(".database-items-table .el-table__row", { hasText: `${name} / db2` });
  await row.getByText("1 键").waitFor();
  await row.getByRole("button", { name: "管理" }).click();
  await page.getByText("Redis 实例管理", { exact: true }).waitFor();
  if (errors.length) throw new Error(errors.join("; "));
  console.log(JSON.stringify({ ok: true, realKeyspace: true, logicalDB: 2, keys: 1, browser: true, manageDrawer: true }));
} catch (error) {
  console.error(`redis logical DB check failed at ${stage}: ` + String(error).split("\n")[0]);
  process.exitCode = 1;
} finally {
  if (id && context) {
    try {
      const deleted = await context.request.delete(base + `/api/redis/instances/${id}`, { headers: { Origin: origin, "X-CSRF-Token": csrf }, data: { confirm_name: name } });
      if (!deleted.ok()) { console.error("redis acceptance cleanup failed"); process.exitCode = 1; }
    } catch { console.error("redis acceptance cleanup failed"); process.exitCode = 1; }
  }
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
