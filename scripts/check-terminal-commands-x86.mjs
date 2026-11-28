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
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "终端", exact: true }).click();
  stage = "category tabs";
  await page.getByRole("tab", { name: "文件操作" }).click();
  if (!await page.locator(".command-grid").getByRole("button", { name: /pwd/ }).isVisible()) throw new Error("file commands missing");
  await page.getByRole("tab", { name: "系统管理" }).click();
  if (await page.locator(".command-grid button").count() !== 7) throw new Error("reference row should have seven commands");
  await page.getByRole("button", { name: "更多命令" }).click();
  if (!await page.locator(".command-grid").getByRole("button", { name: /uptime/ }).isVisible()) throw new Error("expanded command missing");
  await page.getByRole("button", { name: "收起命令" }).click();
  stage = "queued command authorization";
  await page.getByRole("tab", { name: "文件操作" }).click();
  await page.locator(".command-grid").getByRole("button", { name: /pwd/ }).click();
  const dialog = page.getByRole("dialog", { name: "授权受限终端" });
  await dialog.waitFor();
  await dialog.locator("input").first().fill(access.password);
  await dialog.getByRole("button", { name: "验证并连接" }).click();
  await page.locator(".xterm-rows").getByText("/var/lib/panel-tasks/work", { exact: false }).last().waitFor({ timeout: 20000 });
  const output = await page.locator(".xterm-rows").innerText();
  if (!output.includes("pwd") || !output.includes("/var/lib/panel-tasks/work")) throw new Error("queued command did not run in real PTY");
  await page.screenshot({ path: "docs/screenshots/terminal-x86/terminal-commands-live.png", animations: "disabled" });
  const layout = await page.evaluate(() => Object.fromEntries([".terminal-page", ".terminal-workspace", ".terminal-screen", ".xterm-host", ".common-commands"].map(selector => { const rect = document.querySelector(selector).getBoundingClientRect(); return [selector, { top: Math.round(rect.top), bottom: Math.round(rect.bottom), height: Math.round(rect.height) }]; })));
  stage = "mobile";
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`mobile overflow ${overflow}, browser errors ${errors.length}`);
  await page.getByRole("button", { name: "断开连接" }).click();
  await page.getByText("终端会话尚未连接").waitFor();
  console.log(JSON.stringify({ ok: true, tabs: 5, firstRow: 7, queuedCommand: true, realPTY: true, mobileOverflow: overflow, layout }));
} catch (error) {
  console.error(`terminal command check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
