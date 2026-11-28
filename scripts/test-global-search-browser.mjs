#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const output = path.resolve("docs/screenshots/global-search-x86");
fs.mkdirSync(output, { recursive: true });
const report = { checks: [], browserErrors: [] };
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  const csrf = (await login.json()).csrf;
  const sitesResponse = await context.request.get(base + "/api/sites", { headers: { Origin: origin, "X-CSRF-Token": csrf } });
  const sites = await sitesResponse.json();
  const site = sites.find((item) => item.domain);
  if (!site) throw new Error("site fixture missing");
  const page = await context.newPage();
  page.on("pageerror", (error) => report.browserErrors.push(error.message));
  page.on("console", (message) => { if (message.type() === "error" && !message.text().startsWith("Failed to load resource:")) report.browserErrors.push(message.text()); });
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.getByRole("button", { name: "全局搜索" }).click();
  const dialog = page.getByRole("dialog", { name: "全局搜索" });
  const input = dialog.getByRole("textbox", { name: "搜索功能、站点、文件或命令" });
  await input.fill("数据库");
  await dialog.getByRole("button", { name: /功能 数据库/ }).first().click();
  await page.getByRole("heading", { name: "数据库管理" }).waitFor();
  report.checks.push("top-bar search opened a real module");

  await page.keyboard.press("Meta+k");
  await input.fill(site.domain);
  await dialog.getByRole("button", { name: new RegExp(site.name) }).first().click();
  await page.getByRole("heading", { name: "网站管理" }).waitFor();
  const siteFilter = page.getByRole("textbox", { name: "搜索网站" });
  if (await siteFilter.inputValue() !== site.domain) throw new Error("site search did not fill the site filter");
  report.checks.push("keyboard shortcut located a real site and filtered the site list");

  await page.getByRole("button", { name: "全局搜索" }).click();
  await input.fill("index.php");
  await dialog.getByRole("button", { name: /文件 在网站文件中搜索/ }).click();
  await page.getByRole("heading", { name: "文件管理" }).waitFor();
  const fileFilter = page.getByRole("textbox", { name: "搜索当前目录" });
  if (await fileFilter.inputValue() !== "index.php") throw new Error("file search did not reach the file manager");
  report.checks.push("global file search forwarded its query to the selected site's file manager");

  await page.getByRole("button", { name: "全局搜索" }).click();
  await input.fill("刷新当前页面");
  await dialog.getByRole("button", { name: /命令 刷新当前页面/ }).click();
  await dialog.waitFor({ state: "hidden" });
  report.checks.push("refresh command executed and closed the search panel");
  await page.screenshot({ path: path.join(output, "global-search-desktop.png"), animations: "disabled" });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.keyboard.press("Meta+k");
  await dialog.waitFor();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1) throw new Error(`mobile overflow ${overflow}`);
  await page.screenshot({ path: path.join(output, "global-search-mobile.png"), animations: "disabled" });
  report.checks.push("mobile keyboard search opened without horizontal overflow");
  if (report.browserErrors.length) throw new Error(JSON.stringify(report.browserErrors));
  report.mobileOverflow = overflow;
  fs.writeFileSync(path.join(output, "global-search-browser-acceptance.json"), JSON.stringify(report, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, checks: report.checks.length, overflow }));
} finally {
  await browser.close();
}
