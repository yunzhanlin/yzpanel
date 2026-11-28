#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page;
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error("login failed");
  const eventsResponse = await context.request.get(base + "/api/security/login-events", { headers: { Origin: origin } });
  if (!eventsResponse.ok()) throw new Error(`login events status ${eventsResponse.status()}`);
  const events = await eventsResponse.json();
  if (!events.length || events[0].username !== access.username || events[0].result !== "success" || events[0].ip !== "127.0.0.1") throw new Error("live login event missing or IP incorrect");
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "安全", exact: true }).click();
  await page.getByRole("heading", { name: "最近登录日志" }).waitFor();
  await page.getByRole("heading", { name: "最近安全告警" }).waitFor();
  await page.locator(".audit-card tbody tr").first().getByText(access.username).waitFor();
  await page.locator(".audit-card").getByRole("button", { name: "查看全部" }).click();
  const history = page.getByRole("dialog", { name: "登录记录" });
  await history.waitFor();
  if (await history.locator(".security-login-history article").count() !== events.length) throw new Error("login history count differs from API");
  if (!(await history.innerText()).includes(`最近 ${events.length} 条`)) throw new Error("login history scope missing");
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1) throw new Error(`mobile login history overflow ${overflow}`);
  await page.screenshot({ path: "docs/screenshots/reference-pages/security-login-history-mobile.png", animations: "disabled" });
  await page.setViewportSize({ width: 1680, height: 945 });
  await page.keyboard.press("Escape");
  await history.waitFor({ state: "hidden" });
  await page.locator(".dashboard-card").filter({ has: page.getByRole("heading", { name: "SSL 证书部署状态" }) }).getByRole("button", { name: "查看全部" }).click();
  await page.getByRole("heading", { name: "SSL 证书" }).waitFor();
  if (errors.length) throw new Error(errors.join("; "));
  console.log(JSON.stringify({ ok: true, liveLoginEvent: true, sourceIP: true, loginHistory: events.length, certificateNavigation: true, mobileOverflow: overflow }));
} catch (error) {
  console.error("security page check failed: " + String(error).split("\n")[0]);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
