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
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  const original = await context.request.get(base + "/api/security/firewall", { headers: { Origin: origin } });
  if (!original.ok()) throw new Error(`firewall ${original.status()}`);
  const fixture = await original.json();
  const rule = (name, protocol, source, from, to) => ({ id: name, name, protocol, source, port_from: from, port_to: to, action: "accept", enabled: true });
  fixture.config = { ...fixture.config, enabled: true, default_action: "drop", rules: [
    rule("range-1", "tcp", "0.0.0.0/0", 22, 82),
    rule("range-2", "tcp", "0.0.0.0/0", 70, 90),
    rule("range-3", "tcp", "::/0", 70, 90),
    rule("reserved", "tcp", "0.0.0.0/0", 443, 443),
    rule("udp-80", "udp", "0.0.0.0/0", 80, 80),
  ] };
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => {
    if (route.request().url().endsWith("/api/security/firewall") && route.request().method() === "GET")
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(fixture) });
    else await route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) });
  });
  const openSecurity = async () => {
    await page.locator("nav").getByRole("button", { name: "安全", exact: true }).click();
    await page.getByRole("heading", { name: "安全中心", exact: true }).first().waitFor();
  };
  await page.goto(base);
  await openSecurity();
  const card = page.locator(".security-summary .summary-card").nth(1);
  await page.waitForFunction(() => document.querySelectorAll(".security-summary .summary-card")[1]?.querySelector("strong")?.textContent?.trim() === "68");
  if (!(await card.innerText()).includes("68")) throw new Error("overlapping public range undercounted or double-counted");
  fixture.config.default_action = "accept";
  await page.reload();
  await openSecurity();
  await page.waitForFunction(() => document.querySelectorAll(".security-summary .summary-card")[1]?.querySelector("strong")?.textContent?.trim() === "—");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`overflow ${overflow}; browser errors ${errors.length}`);
  console.log(JSON.stringify({ ok: true, overlappingRanges: true, tcpReservedExcluded: true, udpPortCounted: true, defaultAllowUnknown: true, noServerMutation: true, browserErrors: 0, overflow }));
} catch (error) {
  console.error(`firewall risk range failed: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
