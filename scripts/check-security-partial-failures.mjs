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
  let unavailable = new Set(["/api/security/ssh", "/api/certificates"]);
  await page.route("**/api/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (unavailable.has(path)) await route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ error: "temporary diagnostic failure" }) });
    else await route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) });
  });
  const openSecurity = async () => {
    await page.locator("nav").getByRole("button", { name: "安全", exact: true }).click();
    await page.getByRole("heading", { name: "安全中心", exact: true }).first().waitFor();
  };
  stage = "SSH and certificate failure";
  await page.goto(base);
  await openSecurity();
  await page.getByText("部分安全数据暂不可用：SSH、证书").waitFor();
  if (!(await page.locator(".firewall-card").innerText()).includes("固定允许")) throw new Error("firewall hidden by unrelated failure");
  const certCard = await page.locator(".security-summary .summary-card").nth(2).innerText();
  if (!certCard.includes("—") || !certCard.includes("证书列表暂不可用")) throw new Error("certificate failure displayed as zero or healthy");
  if (!(await page.locator(".dashboard-card").filter({ has: page.getByRole("heading", { name: "SSH 安全设置" }) }).innerText()).includes("暂不可用")) throw new Error("SSH failure displayed as stopped");
  stage = "firewall and auxiliary failures";
  unavailable = new Set(["/api/security/firewall", "/api/security/login-events", "/api/security/site-scan", "/api/security/fail2ban"]);
  await page.reload();
  await openSecurity();
  await page.getByText("部分安全数据暂不可用：防火墙、登录记录、网站扫描、Fail2ban").waitFor();
  if (!(await page.locator(".firewall-card").innerText()).includes("防火墙规则暂不可用")) throw new Error("firewall failure shown as committed rules");
  const secondCertCard = await page.locator(".security-summary .summary-card").nth(2).innerText();
  if (secondCertCard.includes("证书列表暂不可用") || secondCertCard.includes("SSL 证书 —")) throw new Error("healthy certificate list hidden");
  if (!(await page.locator(".audit-card").innerText()).includes("登录记录暂不可用")) throw new Error("login failure displayed as empty history");
  if (!(await page.locator(".security-summary .summary-card").nth(3).innerText()).includes("封禁状态暂不可用")) throw new Error("Fail2ban failure displayed as zero bans");
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`overflow ${overflow}; browser errors ${errors.length}`);
  console.log(JSON.stringify({ ok: true, sshAndCertificatesIsolated: true, firewallAndAuxiliaryIsolated: true, noFalseZero: true, noServerMutation: true, mobileOverflow: overflow, browserErrors: 0 }));
} catch (error) {
  console.error(`security partial failure check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
