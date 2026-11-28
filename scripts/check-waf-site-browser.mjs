#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:15184";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const domain = process.env.PANEL_WAF_SITE_DOMAIN;
if (!domain) throw new Error("PANEL_WAF_SITE_DOMAIN is required");
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE, "utf8"));
const output = path.resolve(process.env.PANEL_WAF_BROWSER_OUTPUT || ".local/waf-site-browser");
fs.mkdirSync(output, { recursive: true });
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page;
try {
  const context = await browser.newContext({ viewport: { width: 1672, height: 941 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login HTTP ${login.status()}`);
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("console", message => { if (message.type() === "error") errors.push(message.text()); });
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "网站", exact: true }).click();
  await page.getByRole("textbox", { name: "搜索网站" }).fill(domain);
  const row = page.locator(".site-table tbody tr").filter({ hasText: domain });
  await row.getByRole("button", { name: "更多" }).click();
  await page.getByRole("menuitem", { name: "网站防护 WAF" }).click();
  const dialog = page.getByRole("dialog", { name: /网站设置/ });
  await dialog.waitFor();
  await dialog.locator(".el-loading-mask").waitFor({ state: "hidden" });
  const tab = dialog.getByRole("tab", { name: "网站防护" });
  if (await tab.getAttribute("aria-selected") !== "true") throw new Error("WAF row action did not open the protection tab");
  const toggle = dialog.getByRole("switch", { name: "为此网站启用 WAF" });
  if (await toggle.getAttribute("aria-checked") !== "true") throw new Error("legacy site did not default to protection enabled");
  await toggle.locator("..").click();
  if (await toggle.getAttribute("aria-checked") !== "false") throw new Error("site WAF toggle did not change");
  await page.screenshot({ path: path.join(output, "site-waf-desktop.png"), animations: "disabled" });
  await dialog.getByRole("button", { name: "生成配置预览" }).click();
  const candidate = dialog.getByLabel("待应用网站配置");
  await candidate.waitFor();
  if ((await candidate.textContent()).includes("include /etc/panel/waf/server.d/*.conf;")) throw new Error("preview still applies WAF to an opted-out site");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: path.join(output, "site-waf-mobile.png"), animations: "disabled", fullPage: true });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`browser errors=${JSON.stringify(errors)} mobile overflow=${overflow}`);
  fs.writeFileSync(path.join(output, "acceptance.json"), JSON.stringify({ ok: true, domain, mobileOverflow: overflow, browserErrors: errors }, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, mobileOverflow: overflow, browserErrors: 0 }));
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
