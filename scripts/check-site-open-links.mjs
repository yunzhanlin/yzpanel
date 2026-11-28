#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page, names = [];
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  const response = await context.request.get(base + "/api/sites", { headers: { Origin: origin } });
  if (!response.ok()) throw new Error(`sites ${response.status()}`);
  const raw = await response.json();
  const sites = Array.isArray(raw) ? raw : raw.sites;
  if (!sites || sites.length < 3) throw new Error("need three real site records for route fixture");
  const fixture = structuredClone(raw);
  const list = Array.isArray(fixture) ? fixture : fixture.sites;
  list[0].settings = { ...list[0].settings, public_ingress: true, tls: { certificate_id: "f".repeat(32) } };
  list[1].settings = { ...list[1].settings, public_ingress: true, tls: undefined };
  list[2].settings = { ...list[2].settings, public_ingress: false, tls: { certificate_id: "f".repeat(32) } };
  names = list.slice(0, 3).map(site => site.domain);
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => {
    if (route.request().url().endsWith("/api/sites") && route.request().method() === "GET")
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(fixture) });
    else await route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) });
  });
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "网站", exact: true }).click();
  await page.getByRole("heading", { name: "网站管理", exact: true }).first().waitFor();
  const expected = [`https://${names[0]}`, `http://${names[1]}`, `http://${names[2]}:19101`];
  for (let i = 0; i < names.length; i++) {
    const link = page.locator(".site-table").getByRole("link", { name: names[i], exact: true });
    await link.waitFor();
    if ((await link.getAttribute("href")) !== expected[i] || (await link.getAttribute("target")) !== "_blank" || !(await link.getAttribute("rel"))?.includes("noopener"))
      throw new Error(`wrong scheme or window safety for site ${i + 1}`);
  }
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`overflow ${overflow}; browser errors ${errors.length}`);
  console.log(JSON.stringify({ ok: true, publicTLS: true, publicHTTP: true, internalHTTP: true, noServerMutation: true, mobileOverflow: overflow, browserErrors: 0 }));
} catch (error) {
  console.error(`site open links failed: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
