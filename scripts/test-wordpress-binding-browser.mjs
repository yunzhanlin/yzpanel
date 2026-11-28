#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const state = JSON.parse(fs.readFileSync(".local/m32-wordpress-binding-state.json", "utf8"));
const output = path.resolve("docs/screenshots/wordpress-x86");
fs.mkdirSync(output, { recursive: true });
const browser = await chromium.launch({ channel: "chrome", headless: true });
const report = { checks: [], browserErrors: [] };
let page;
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login HTTP ${login.status()}`);
  page = await context.newPage();
  page.on("pageerror", (error) => report.browserErrors.push(error.message));
  await page.route("**/api/**", async (route) => {
    const response = await route.fetch({ headers: { ...route.request().headers(), origin } });
    await route.fulfill({ response });
  });
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "软件商店", exact: true }).click();
  const docker = page.locator(".bundle-item").filter({ hasText: "Docker 环境" });
  await docker.getByRole("button", { name: "打开管理" }).click();
  const dialog = page.getByRole("dialog", { name: "Docker 管理" });
  const row = dialog.locator(`[data-compose-project="${state.project_name}"]`);
  await row.waitFor();
  await row.getByText("网站：WordPress 域名验收").waitFor();
  if (await row.getByRole("button", { name: "绑定网站" }).count()) throw new Error("bound project still offers duplicate binding");
  report.checks.push("real bound WordPress project shows site name and hides duplicate bind action");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1) throw new Error("desktop horizontal overflow");
  await page.screenshot({ path: path.join(output, "wordpress-bound-desktop.png"), animations: "disabled" });
  report.checks.push("desktop project list has no page overflow");
  await page.setViewportSize({ width: 390, height: 844 });
  await row.getByText("网站：WordPress 域名验收").waitFor();
  const mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (mobileOverflow > 1) throw new Error("mobile horizontal overflow");
  await page.screenshot({ path: path.join(output, "wordpress-bound-mobile.png"), animations: "disabled" });
  report.checks.push("390px bound project remains readable without page overflow");
  if (report.browserErrors.length) throw new Error(JSON.stringify(report.browserErrors));
  fs.writeFileSync(path.join(output, "wordpress-binding-browser-acceptance.json"), JSON.stringify(report, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, checks: report.checks.length }));
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
