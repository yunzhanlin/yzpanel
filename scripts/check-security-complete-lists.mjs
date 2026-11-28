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
  const sites = Array.from({ length: 12 }, (_, i) => ({ site_id: `${(i + 1).toString(16).padStart(32, "0")}`, domain: `site-${i + 1}.example.test`, status: "safe", findings: i === 11 ? [{ path: "/public/test.bak", rule: "backup", severity: "medium", description: "备份文件名需要核对" }] : [] }));
  const ips = Array.from({ length: 26 }, (_, i) => `203.0.113.${i + 1}`);
  const loginEvents = Array.from({ length: 25 }, (_, i) => ({ id: i + 1, username: "admin", ip: `198.51.100.${i + 1}`, result: "failed", created_at: new Date(Date.now() - i * 60000).toISOString() }));
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => {
    const url = route.request().url();
    if (url.endsWith("/api/security/site-scan")) await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ scanned_at: new Date().toISOString(), partial: false, sites }) });
    else if (url.endsWith("/api/security/fail2ban")) await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ installed: true, active: true, jails: [{ name: "sshd", currently_banned: ips.length, total_banned: ips.length, banned_ips: ips }] }) });
    else if (url.endsWith("/api/security/login-events")) await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(loginEvents) });
    else if (url.endsWith("/api/security/ssh")) {
      const response = await route.fetch({ headers: { ...route.request().headers(), origin } });
      const data = await response.json();
      data.warnings = Array.from({ length: 8 }, (_, i) => `测试风险提示 ${i + 1}`);
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(data) });
    }
    else await route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) });
  });
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "安全", exact: true }).click();
  await page.getByRole("heading", { name: "网站安全扫描" }).waitFor();
  const scanCard = page.locator("article.dashboard-card").filter({ has: page.getByRole("heading", { name: "网站安全扫描" }) });
  const banCard = page.locator("article.dashboard-card").filter({ has: page.getByRole("heading", { name: "IP 封禁（Fail2ban）" }) });
  stage = "complete scan list";
  await scanCard.locator("tbody tr").first().waitFor();
  await page.waitForFunction(() => [...document.querySelectorAll("article.dashboard-card")].some(card => card.querySelector("h2")?.textContent === "网站安全扫描" && card.querySelectorAll("tbody tr").length === 3));
  if (await scanCard.locator("tbody tr").count() !== 3) throw new Error("scan summary should show three sites");
  await scanCard.getByRole("button", { name: "查看全部" }).click();
  const scanDialog = page.getByRole("dialog", { name: "网站安全扫描结果" });
  await scanDialog.waitFor();
  if (await scanDialog.locator(".security-complete-list article").count() !== 10) throw new Error("scan page one not paginated to ten");
  await scanDialog.getByRole("button", { name: "下一页" }).click();
  if (await scanDialog.locator(".security-complete-list article").count() !== 2 || !(await scanDialog.innerText()).includes("site-12.example.test")) throw new Error("scan page two missing last site");
  await scanDialog.getByRole("button", { name: "查看", exact: true }).last().click();
  await page.getByRole("dialog", { name: "网站安全扫描 · site-12.example.test" }).waitFor();
  if (!(await page.getByRole("dialog", { name: "网站安全扫描 · site-12.example.test" }).innerText()).includes("/public/test.bak")) throw new Error("last site detail missing");
  await page.keyboard.press("Escape");
  stage = "complete Fail2ban list";
  if (await banCard.locator("tbody tr").count() !== 5) throw new Error("Fail2ban summary should show five IPs");
  await banCard.getByRole("button", { name: "查看全部" }).click();
  const banDialog = page.getByRole("dialog", { name: "IP 封禁记录" });
  await banDialog.waitFor();
  if (await banDialog.locator(".security-complete-list article").count() !== 20) throw new Error("ban page one not paginated to twenty");
  await banDialog.getByRole("button", { name: "下一页" }).click();
  if (await banDialog.locator(".security-complete-list article").count() !== 6 || !(await banDialog.innerText()).includes("203.0.113.26")) throw new Error("ban page two missing last IP");
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`mobile overflow ${overflow}, browser errors ${errors.length}`);
  await page.screenshot({ path: "docs/screenshots/reference-pages/security-complete-list-mobile.png", animations: "disabled" });
  stage = "all suggestions and alerts";
  await page.keyboard.press("Escape");
  const suggestionCard = page.locator("article.dashboard-card").filter({ has: page.getByRole("heading", { name: "安全建议" }) });
  await suggestionCard.getByRole("button", { name: "查看全部" }).click();
  const suggestionDialog = page.getByRole("dialog", { name: "全部安全建议" });
  await suggestionDialog.waitFor();
  if (!(await suggestionDialog.innerText()).includes("测试风险提示 8")) throw new Error("last safety suggestion hidden");
  await page.keyboard.press("Escape");
  const alertCard = page.locator("article.dashboard-card").filter({ has: page.getByRole("heading", { name: "最近安全告警" }) });
  await alertCard.getByRole("button", { name: "查看全部" }).click();
  const alertDialog = page.getByRole("dialog", { name: "安全告警记录" });
  await alertDialog.waitFor();
  if (await alertDialog.locator(".security-complete-list article").count() !== 20) throw new Error("alert page one missing records");
  await alertDialog.getByRole("button", { name: "下一页" }).click();
  if (!(await alertDialog.innerText()).includes("198.51.100.25") || !(await alertDialog.innerText()).includes("测试风险提示 8")) throw new Error("older alert or suggestion missing on later page");
  const alertOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (alertOverflow > 1 || errors.length) throw new Error(`mobile alert overflow ${alertOverflow}, browser errors ${errors.length}`);
  await page.screenshot({ path: "docs/screenshots/reference-pages/security-alert-history-mobile.png", animations: "disabled" });
  console.log(JSON.stringify({ ok: true, scanSites: sites.length, bannedIPs: ips.length, loginFailures: loginEvents.length, completeSuggestions: true, completeAlerts: true, detail: true, mobileOverflow: alertOverflow, browserErrors: 0 }));
} catch (error) {
  console.error(`security complete lists failed at ${stage}: ${String(error).split("\n")[0]}`);
  if (page) await page.screenshot({ path: "docs/screenshots/reference-pages/security-complete-list-failed.png", fullPage: true }).catch(() => {});
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
