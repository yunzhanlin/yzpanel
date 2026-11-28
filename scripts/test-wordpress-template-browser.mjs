#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const output = path.resolve("docs/screenshots/wordpress-x86");
fs.mkdirSync(output, { recursive: true });
const browser = await chromium.launch({ channel: "chrome", headless: true });
const report = { checks: [], browserErrors: [] };
let activePage;
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  const page = await context.newPage();
  activePage = page;
  page.on("pageerror", (error) => report.browserErrors.push(error.message));
  await page.route("**/api/**", async (route) => {
    const response = await route.fetch({ headers: { ...route.request().headers(), origin } });
    await route.fulfill({ response });
  });
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "软件商店", exact: true }).click();
  const blog = page.locator(".bundle-item").filter({ hasText: "博客系统" });
  await blog.getByRole("button", { name: "部署应用" }).click();
  const dialog = page.getByRole("dialog", { name: "创建 Compose 项目" });
  await dialog.waitFor();
  await dialog.getByText("WordPress 博客", { exact: false }).first().waitFor();
  report.checks.push("blog recommendation opens WordPress template rather than runtime installer");
  const desktopOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (desktopOverflow > 1) throw new Error("desktop horizontal overflow");
  await page.screenshot({ path: path.join(output, "wordpress-template-desktop.png"), animations: "disabled" });
  report.checks.push("desktop WordPress creation form has no horizontal overflow");
  await page.setViewportSize({ width: 390, height: 844 });
  await dialog.getByText("WordPress 博客", { exact: false }).first().waitFor();
  const mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (mobileOverflow > 1) throw new Error("mobile horizontal overflow");
  await page.screenshot({ path: path.join(output, "wordpress-template-mobile.png"), animations: "disabled" });
  report.checks.push("390px WordPress creation form remains accessible without horizontal overflow");
  if (report.browserErrors.length) throw new Error(JSON.stringify(report.browserErrors));
  fs.writeFileSync(path.join(output, "wordpress-browser-acceptance.json"), JSON.stringify(report, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, checks: report.checks.length }));
  await page.unrouteAll({ behavior: "ignoreErrors" });
} finally {
  await activePage?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
