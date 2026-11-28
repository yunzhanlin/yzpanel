#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const output = path.resolve("docs/screenshots/apache-sites-x86");
fs.mkdirSync(output, { recursive: true });
const report = { checks: [], browserErrors: [] };
const browser = await chromium.launch({ channel: "chrome", headless: true });
let activePage;

try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 }, deviceScaleFactor: 1 });
  const page = await context.newPage();
  activePage = page;
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  await page.route("**/api/**", async (route) => {
    const response = await route.fetch({ headers: { ...route.request().headers(), origin } });
    await route.fulfill({ response });
  });
  page.on("pageerror", (error) => report.browserErrors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error" && !message.text().startsWith("Failed to load resource:")) report.browserErrors.push(message.text());
  });
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "网站", exact: true }).click();
  await page.getByText("全部网站", { exact: false }).first().waitFor();
  const firstRow = page.locator(".el-table__row").first();
  await firstRow.waitFor();
  await firstRow.getByRole("button", { name: "设置", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: /网站设置/ });
  await dialog.waitFor();
  await dialog.locator(".el-loading-mask").waitFor({ state: "hidden" });
  await dialog.getByRole("radio", { name: "Nginx", exact: true }).waitFor();
  await dialog.getByRole("radio", { name: "Apache 2.4.68", exact: true }).waitFor();
  report.checks.push("website settings exposes exact Nginx and Apache 2.4.68 choices");
  await dialog.getByText("Apache 2.4.68", { exact: true }).click();
  await dialog.getByText("Nginx 处理 80/443", { exact: false }).waitFor();
  await dialog.getByRole("button", { name: "生成配置预览", exact: true }).click();
  const candidate = dialog.getByLabel("待应用网站配置");
  await candidate.waitFor();
  if (!(await candidate.textContent()).includes("proxy_pass http://127.0.0.1:19080")) throw new Error("Apache loopback proxy missing from preview");
  report.checks.push("preview shows Nginx ingress proxying the selected site to loopback Apache");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1) throw new Error(`desktop overflow ${overflow}`);
  await page.screenshot({ path: path.join(output, "apache-site-settings-desktop.png"), animations: "disabled" });
  report.checks.push("1680 by 945 settings dialog renders without horizontal overflow");
  await page.setViewportSize({ width: 390, height: 844 });
  await dialog.waitFor();
  const mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (mobileOverflow > 1) throw new Error(`mobile overflow ${mobileOverflow}`);
  await page.screenshot({ path: path.join(output, "apache-site-settings-mobile.png"), animations: "disabled", fullPage: true });
  report.checks.push("390 by 844 settings dialog remains usable without horizontal overflow");
  if (report.browserErrors.length) throw new Error(JSON.stringify(report.browserErrors));
  report.desktopOverflow = overflow;
  report.mobileOverflow = mobileOverflow;
  fs.writeFileSync(path.join(output, "apache-site-browser-acceptance.json"), JSON.stringify(report, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, checks: report.checks.length, overflow, mobileOverflow }));
} finally {
  if (activePage) await activePage.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
