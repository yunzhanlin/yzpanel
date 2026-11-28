#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const output = path.resolve("docs/screenshots/topbar-health-x86");
fs.mkdirSync(output, { recursive: true });
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  const csrf = (await login.json()).csrf;
  const response = await context.request.get(base + "/api/overview", { headers: { Origin: origin, "X-CSRF-Token": csrf } });
  const actual = await response.json();
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await context.route("**/api/overview", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ...actual, nginx_active: false }) }));
  await page.goto(base);
  await page.locator(".health-badge.warning").getByText("网站入口待检查").waitFor();
  await page.screenshot({ path: path.join(output, "website-ingress-warning.png"), animations: "disabled" });
  await context.unrouteAll();
  await context.route("**/api/overview", (route) => route.abort());
  await page.reload();
  await page.locator(".health-badge.error").getByText("连接异常").waitFor();
  await context.unrouteAll();
  await page.reload();
  await page.locator(".health-badge.ok").getByText("服务器运行正常").waitFor();
  if (errors.length) throw new Error(JSON.stringify(errors));
  const report = { checks: ["stopped Nginx changed the status badge to warning", "overview API failure changed it to error", "restored live overview changed it back to healthy"], browserErrors: errors };
  fs.writeFileSync(path.join(output, "topbar-health-browser-acceptance.json"), JSON.stringify(report, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, checks: report.checks.length }));
} finally {
  await browser.close();
}
