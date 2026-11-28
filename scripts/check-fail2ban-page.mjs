#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const fixtureIP = "192.0.2.23";
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page;
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login status ${login.status()}`);
  const statusResponse = await context.request.get(base + "/api/security/fail2ban", { headers: { Origin: origin } });
  if (!statusResponse.ok()) throw new Error(`status ${statusResponse.status()}`);
  const status = await statusResponse.json();
  if (!status.installed || !status.active || !status.jails.some(jail => jail.name === "sshd" && jail.banned_ips.includes(fixtureIP))) throw new Error("live sshd ban missing");

  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "安全", exact: true }).click();
  await page.getByRole("heading", { name: "IP 封禁（Fail2ban）" }).waitFor();
  const row = page.locator("tr", { hasText: fixtureIP });
  await row.getByRole("button", { name: "解封" }).click();
  await page.getByRole("button", { name: "解除封禁" }).click();
  await page.getByText("当前没有封禁 IP").waitFor();
  const afterResponse = await context.request.get(base + "/api/security/fail2ban", { headers: { Origin: origin } });
  const after = await afterResponse.json();
  if (!afterResponse.ok() || after.jails.some(jail => jail.banned_ips.includes(fixtureIP))) throw new Error("unban did not persist");
  if (errors.length) throw new Error(errors.join("; "));
  console.log(JSON.stringify({ ok: true, activeJails: status.jails.length, liveBan: true, browserUnban: true, persisted: true }));
} catch (error) {
  console.error("fail2ban check failed: " + String(error).split("\n")[0]);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
