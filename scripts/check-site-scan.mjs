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
  const session = await login.json();
  const scan = await context.request.post(base + "/api/security/site-scan", { headers: { Origin: origin, "X-CSRF-Token": session.csrf }, data: {} });
  if (!scan.ok()) throw new Error(`scan status ${scan.status()}`);
  const result = await scan.json();
  if (!result.scanned_at || !Array.isArray(result.sites) || !result.sites.length) throw new Error("scan report empty");
  if (process.env.PANEL_EXPECT_FINDING && !result.sites.some(site => site.findings.some(item => item.path === process.env.PANEL_EXPECT_FINDING))) throw new Error("expected finding missing");
  const savedResponse = await context.request.get(base + "/api/security/site-scan", { headers: { Origin: origin } });
  const saved = await savedResponse.json();
  if (!savedResponse.ok() || saved.scanned_at !== result.scanned_at || saved.sites.length !== result.sites.length) throw new Error("scan report did not persist");
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "安全", exact: true }).click();
  await page.getByRole("heading", { name: "网站安全扫描" }).waitFor();
  await page.locator(".scan-detail-button").first().click();
  await page.getByText("此扫描检查受管网站公开目录两级深度", { exact: false }).waitFor();
  if (errors.length) throw new Error(errors.join("; "));
  console.log(JSON.stringify({ ok: true, sites: result.sites.length, findings: result.sites.reduce((n, site) => n + site.findings.length, 0), partial: result.partial, persisted: true, browser: true }));
} catch (error) {
  console.error("site scan check failed: " + String(error).split("\n")[0]);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
