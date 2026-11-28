#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page, stage = "login";
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  const getHistory = async () => {
    const response = await context.request.get(base + "/api/databases/connections/history", { headers: { Origin: origin } });
    if (!response.ok()) throw new Error(`history ${response.status()}`);
    return (await response.json()).samples;
  };
  const history = await getHistory();
  if (!history.length) throw new Error("server worker has not recorded a sample");
  if (!history.every(item => item.sampled_at > 0 && (item.mysql === null || Number.isInteger(item.mysql)) && (item.redis === null || Number.isInteger(item.redis)))) throw new Error("invalid server history");
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  const databaseNav = page.locator("nav").getByRole("button", { name: "数据库", exact: true });
  const chart = page.locator(".database-connection-chart svg");
  stage = "initial render";
  await page.goto(base);
  await databaseNav.click();
  await page.getByRole("heading", { name: "数据库连接统计" }).waitFor();
  await page.waitForFunction(() => document.querySelector(".database-chart-axis")?.textContent?.includes("次采样") || document.querySelector(".database-chart-axis")?.textContent?.includes("正在采样"));
  if (!(await page.locator(".database-connection-chart").getAttribute("aria-label")).includes("24 小时")) throw new Error("24-hour scope missing");
  await chart.focus();
  const tooltip = page.locator(".database-connection-tooltip");
  await tooltip.waitFor();
  const last = history.at(-1);
  const tooltipText = await tooltip.innerText();
  if (!tooltipText.includes(`MySQL：${last.mysql === null ? "暂不可用" : `${last.mysql} 个连接`}`) || !tooltipText.includes(`Redis：${last.redis === null ? "暂不可用" : `${last.redis} 个连接`}`)) throw new Error("tooltip disagrees with server sample");
  stage = "reload persistence";
  await page.reload();
  await databaseNav.click();
  await page.waitForFunction(() => document.querySelector(".database-chart-axis")?.textContent?.includes("次采样") || document.querySelector(".database-chart-axis")?.textContent?.includes("正在采样"));
  await chart.focus();
  await tooltip.waitFor();
  const reloaded = await getHistory();
  if (!reloaded.some(item => item.sampled_at === last.sampled_at && item.mysql === last.mysql && item.redis === last.redis)) throw new Error("server history lost after reload");
  await page.keyboard.press("ArrowLeft");
  if (!await tooltip.count()) throw new Error("keyboard reading disappeared");
  await page.screenshot({ path: "docs/screenshots/reference-pages/database-connection-tooltip.png", animations: "disabled" });
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`mobile overflow ${overflow}, browser errors ${errors.length}`);
  console.log(JSON.stringify({ ok: true, serverSamples: history.length, latest: { mysql: last.mysql, redis: last.redis }, retainedAfterReload: true, keyboard: true, mobileOverflow: overflow }));
} catch (error) {
  console.error(`database connection chart failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
