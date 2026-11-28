#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const pages = [
  ["数据库", "数据库管理"], ["面板设置", "面板设置"], ["终端", "在线终端"],
  ["监控", "系统监控"], ["计划任务", "计划任务"], ["软件商店", "软件商店"],
  ["安全", "安全中心"], ["文件", "文件管理"], ["网站", "网站管理"],
];
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page, stage = "login";
try {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1 });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  page = await context.newPage();
  const errors = [], report = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  for (const [nav, heading] of pages) {
    stage = nav;
    await page.getByRole("button", { name: "展开导航" }).click();
    await page.locator("nav").getByRole("button", { name: nav, exact: true }).click();
    await page.getByRole("heading", { name: heading, exact: true }).first().waitFor();
    await page.waitForTimeout(500);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    report.push({ page: nav, overflow });
    if (overflow > 1) throw new Error(`horizontal overflow ${overflow}px`);
  }
  if (errors.length) throw new Error(`browser errors ${errors.length}`);
  fs.writeFileSync("docs/screenshots/reference-pages/mobile-matrix.json", JSON.stringify({ viewport: "390x844", pages: report, browserErrors: errors.length }, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, pages: report.length, maxOverflow: Math.max(...report.map(item => item.overflow)), browserErrors: 0 }));
} catch (error) {
  console.error(`mobile matrix failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
