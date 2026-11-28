#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const state = JSON.parse(fs.readFileSync(".local/m32-wordpress-binding-state.json", "utf8"));
const output = path.resolve("docs/screenshots/wordpress-x86");
fs.mkdirSync(output, { recursive: true });
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page;
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login HTTP ${login.status()}`);
  page = await context.newPage();
  await page.route("**/api/**", async (route) => {
    const response = await route.fetch({ headers: { ...route.request().headers(), origin } });
    await route.fulfill({ response });
  });
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "网站", exact: true }).click();
  const row = page.getByRole("row").filter({ hasText: state.domain });
  await row.waitFor();
  await row.getByRole("button", { name: "更多" }).click();
  await page.getByRole("menuitem", { name: "归档网站" }).click();
  const confirm = page.getByRole("dialog", { name: "归档网站" });
  await confirm.getByText(state.domain, { exact: false }).waitFor();
  const desktopOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (desktopOverflow > 1) throw new Error("desktop page overflow");
  await page.screenshot({ path: path.join(output, "site-archive-confirm-desktop.png"), animations: "disabled" });
  await page.setViewportSize({ width: 390, height: 844 });
  const mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (mobileOverflow > 1) throw new Error("mobile page overflow");
  await page.screenshot({ path: path.join(output, "site-archive-confirm-mobile.png"), animations: "disabled" });
  await confirm.getByRole("button", { name: "取消" }).click();
  console.log(JSON.stringify({ ok: true, checks: 3 }));
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
