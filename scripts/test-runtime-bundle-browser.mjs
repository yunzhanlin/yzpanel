#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const output = path.resolve("docs/screenshots/runtime-bundle-x86");
fs.mkdirSync(output, { recursive: true });
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  const csrf = (await login.json()).csrf;
  const beforeResponse = await context.request.get(base + "/api/jobs", { headers: { Origin: origin, "X-CSRF-Token": csrf } });
  const before = await beforeResponse.json();
  let bundleRequests = [];
  const page = await context.newPage();
  page.on("request", (request) => {
    if (request.url().endsWith("/api/runtimes/install-bundle")) bundleRequests.push({ body: request.postDataJSON(), key: request.headers()["idempotency-key"] });
  });
  await page.route("**/api/runtimes", async (route) => {
    const response = await route.fetch();
    const payload = await response.json();
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ...payload, installed: payload.installed.filter((item) => !item.id.startsWith("php-") && !item.id.startsWith("mysql-")) }) });
  });
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "软件商店", exact: true }).click();
  const lnmp = page.locator(".bundle-item").filter({ hasText: "LNMP" });
  await lnmp.getByRole("button", { name: "一键安装" }).click();
  await page.getByRole("dialog", { name: "一键安装 LNMP" }).getByRole("button", { name: "开始安装" }).click();
  await page.getByRole("heading", { name: "任务中心" }).waitFor();
  if (bundleRequests.length !== 1 || bundleRequests[0].body.release_ids.length !== 3 || !bundleRequests[0].key) throw new Error(`bundle button did not send one complete request: ${JSON.stringify(bundleRequests)}`);
  const afterResponse = await context.request.get(base + "/api/jobs", { headers: { Origin: origin, "X-CSRF-Token": csrf } });
  const after = await afterResponse.json();
  if (after.length !== before.length) throw new Error("all-installed bundle unexpectedly queued an install");
  await page.screenshot({ path: path.join(output, "bundle-queued-desktop.png"), animations: "disabled" });
  const report = { checks: ["LNMP button submitted all selected versions in one request", "request had an idempotency key and reached the real x86 API", "server skipped already installed releases without new jobs"], bundleRequestCount: bundleRequests.length };
  fs.writeFileSync(path.join(output, "runtime-bundle-browser-acceptance.json"), JSON.stringify(report, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, checks: report.checks.length }));
} finally {
  await browser.close();
}
