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
  const trafficResponse = await context.request.get(base + "/api/sites/traffic", { headers: { Origin: origin } });
  if (!trafficResponse.ok()) throw new Error(`traffic ${trafficResponse.status()}`);
  const traffic = await trafficResponse.json();
  if (!traffic.days?.length) throw new Error("real traffic days missing");
  const day = traffic.days.find(item => item.bytes > 0 || item.requests > 0) || traffic.days[Math.min(3, traffic.days.length - 1)];
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "网站", exact: true }).click();
  stage = "desktop tooltip";
  const maxBytes = Math.max(0, ...traffic.days.map(item => item.bytes));
  const unit = maxBytes >= 1073741824 ? "GB" : maxBytes >= 1048576 ? "MB" : maxBytes >= 1024 ? "KB" : "B";
  await page.locator(".site-chart-unit").getByText(`流量（${unit}）`, { exact: false }).waitFor();
  await page.waitForFunction(expected => document.querySelectorAll(".site-chart-shell svg text").length === expected, traffic.days.length + 5);
  const tickCount = await page.locator(".site-chart-shell svg text").count();
  if (tickCount !== traffic.days.length + 5) throw new Error(`seven-day ticks or five value ticks missing: got ${tickCount}, API days ${traffic.days.length}`);
  const point = page.locator(`.site-chart-shell svg rect[aria-label^="${day.date} 流量"]`);
  await point.waitFor();
  await point.hover();
  const tooltip = page.locator(".site-chart-tooltip");
  await tooltip.waitFor();
  const text = await tooltip.innerText();
  const amount = day.bytes < 1024 ? `${day.bytes} B` : day.bytes < 1048576 ? `${(day.bytes / 1024).toFixed(2)} KB` : day.bytes < 1073741824 ? `${(day.bytes / 1048576).toFixed(2)} MB` : `${(day.bytes / 1073741824).toFixed(2)} GB`;
  if (!text.includes(day.date) || !text.includes(amount) || !text.includes(day.requests.toLocaleString("zh-CN") + " 次")) throw new Error(`tooltip disagrees with API: ${text}`);
  await page.screenshot({ path: "docs/screenshots/reference-pages/site-traffic-tooltip.png" });
  stage = "keyboard and mobile";
  await page.mouse.move(0, 0);
  if (await tooltip.count()) throw new Error("pointer tooltip persisted");
  await point.focus();
  await tooltip.waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`mobile overflow ${overflow}, browser errors ${errors.length}`);
  console.log(JSON.stringify({ ok: true, date: day.date, bytes: day.bytes, requests: day.requests, keyboard: true, mobileOverflow: overflow }));
} catch (error) {
  console.error(`site traffic tooltip failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
