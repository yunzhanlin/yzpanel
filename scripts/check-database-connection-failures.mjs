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
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  const minute = Math.floor(Date.now() / 60000) * 60;
  const fixture = [
    { sampled_at: minute - 180, mysql: 7, redis: 2 },
    { sampled_at: minute - 120, mysql: null, redis: 3 },
    { sampled_at: minute - 60, mysql: 8, redis: 2 },
  ];
  let failRedis = true;
  let failMySQL = false;
  await page.route("**/api/**", async route => {
    const url = route.request().url();
    if (url.endsWith("/api/databases/connections/history")) {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ samples: fixture, window_seconds: 86400 }) });
    } else if ((failRedis && url.endsWith("/api/redis/instances")) || (failMySQL && url.endsWith("/api/databases/connections"))) {
      await route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ error: "test outage" }) });
    } else {
      await route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) });
    }
  });
  const nav = name => page.locator("nav").getByRole("button", { name, exact: true });
  const legend = page.locator(".database-chart-legend");
  const chart = page.locator(".database-connection-chart svg");
  stage = "Redis outage and persisted gap";
  await page.goto(base);
  await nav("数据库").click();
  await page.waitForFunction(() => document.querySelector(".database-chart-axis")?.textContent?.includes("3 次采样"));
  if (!(await legend.innerText()).includes("Redis —")) throw new Error("Redis outage was not marked unknown");
  if (await chart.locator("polyline.mysql-line").count()) throw new Error("line crossed unknown MySQL sample");
  if (await chart.locator("circle.mysql-point").count() !== 2) throw new Error("valid MySQL points missing");
  if (await chart.locator("polyline.redis-line").count() !== 1) throw new Error("continuous Redis line missing");
  await chart.focus();
  await page.keyboard.press("ArrowLeft");
  const tooltip = await page.locator(".database-connection-tooltip").innerText();
  if (!tooltip.includes("MySQL：暂不可用") || !tooltip.includes("Redis：3 个连接")) throw new Error("unknown sample tooltip incorrect");
  await page.screenshot({ path: "docs/screenshots/reference-pages/database-connection-failure-gap.png", animations: "disabled" });
  stage = "live legend recovery";
  failRedis = false;
  failMySQL = true;
  await nav("网站").click();
  await nav("数据库").click();
  await page.waitForFunction(() => document.querySelector(".database-chart-legend")?.textContent?.includes("MySQL —"));
  if (!(await legend.innerText()).includes("MySQL —")) throw new Error("MySQL outage was not marked unknown");
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`mobile overflow ${overflow}, browser errors ${errors.length}`);
  console.log(JSON.stringify({ ok: true, sourceFailureGap: true, noFalseZero: true, keyboard: true, mobileOverflow: overflow }));
} catch (error) {
  console.error(`database connection failure check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
