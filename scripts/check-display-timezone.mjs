#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page, stage = "login", latestSample = "";
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => {
    const response = await route.fetch({ headers: { ...route.request().headers(), origin } });
    if (route.request().url().endsWith("/api/overview") && response.ok()) latestSample = (await response.json()).sampled_at;
    await route.fulfill({ response });
  });
  const openSettings = async () => {
    await page.locator("nav").getByRole("button", { name: "面板设置", exact: true }).click();
    await page.getByRole("heading", { name: "基本设置" }).first().waitFor();
    await page.locator(".access-config .el-form-item").filter({ hasText: "时区设置" }).locator(".el-select").waitFor();
  };
  const timeZoneSelect = () => page.locator(".access-config .el-form-item").filter({ hasText: "时区设置" }).locator(".el-select");
  const displayedServerTime = () => page.locator("dd[title='来自服务器采样时间，按面板界面时区显示']").innerText();
  const expected = zone => new Date(latestSample).toLocaleString("zh-CN", { hour12: false, timeZone: zone });
  stage = "open settings";
  await page.goto(base);
  await openSettings();
  if (!latestSample) throw new Error("server sample missing");
  stage = "select UTC";
  await timeZoneSelect().click();
  await page.getByRole("option", { name: /协调世界时/ }).click();
  if ((await displayedServerTime()) !== expected("UTC")) throw new Error("server time did not update to UTC");
  stage = "select Tokyo";
  await timeZoneSelect().click();
  await page.getByRole("option", { name: /东京/ }).click();
  if ((await displayedServerTime()) !== expected("Asia/Tokyo")) throw new Error("server time did not update to Tokyo");
  stage = "persist across refresh";
  await page.reload();
  await openSettings();
  if ((await page.evaluate(() => localStorage.getItem("panel-display-time-zone"))) !== "Asia/Tokyo") throw new Error("time zone preference lost after reload");
  if ((await displayedServerTime()) !== expected("Asia/Tokyo")) throw new Error("time zone display lost after reload");
  stage = "cross-page security time";
  const eventsResponse = await context.request.get(base + "/api/security/login-events", { headers: { Origin: origin } });
  if (!eventsResponse.ok()) throw new Error(`login events ${eventsResponse.status()}`);
  const events = await eventsResponse.json();
  if (events.length) {
    await page.locator("nav").getByRole("button", { name: "安全", exact: true }).click();
    await page.waitForFunction(() => document.querySelector(".audit-card tbody tr td")?.textContent?.trim() !== "暂无新版本登录记录");
    const firstRow = await page.locator(".audit-card tbody tr").first().innerText();
    const firstTime = new Date(events[0].created_at).toLocaleString("zh-CN", { hour12: false, timeZone: "Asia/Tokyo" });
    if (!firstRow.includes(firstTime)) throw new Error(`security login time ignored display time zone: expected ${firstTime}, shown ${(await page.locator(".audit-card tbody tr").first().locator("td").first().innerText())}`);
  }
  stage = "mobile settings";
  await openSettings();
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`overflow ${overflow}; browser errors ${errors.length}`);
  console.log(JSON.stringify({ ok: true, utcAndTokyoLive: true, persistedAfterRefresh: true, securityTimeMatches: events.length > 0, serverSampleUnchanged: true, mobileOverflow: overflow, browserErrors: 0 }));
} catch (error) {
  console.error(`display time zone check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
