#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_QA_BASE || "http://127.0.0.1:15184";
const origin = process.env.PANEL_QA_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_QA_ACCESS, "utf8"));
const output = path.resolve(process.env.PANEL_QA_OUTPUT || ".local/waf-events-browser");
fs.mkdirSync(output, { recursive: true });
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 1672, height: 941 } });
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("console", message => { if (message.type() === "error") errors.push(message.text()); });
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  const login = await page.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login HTTP ${login.status()}`);
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "软件商店", exact: true }).click();
  await page.getByLabel("软件分类筛选").selectOption("security");
  const card = page.locator(".security-runtime-card").filter({ hasText: "Nginx 请求防火墙" });
  await card.getByRole("button", { name: "打开管理" }).click();
  const dialog = page.getByRole("dialog", { name: /Nginx 请求防火墙/ });
  await dialog.getByText("最近防护事件").waitFor();
  await dialog.locator(".security-app-events tbody tr").first().waitFor();
  const eventCount = await dialog.locator(".security-app-events tbody tr").count();
  if (eventCount < 2 || !(await dialog.locator(".security-app-events").textContent()).includes("查询参数")) throw new Error("real WAF events missing from UI");
  await page.screenshot({ path: path.join(output, "events-desktop.png"), animations: "disabled" });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: path.join(output, "events-mobile.png"), animations: "disabled", fullPage: true });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`browser errors=${JSON.stringify(errors)} mobile overflow=${overflow}`);
  const result = { ok: true, eventCount, mobileOverflow: overflow, browserErrors: errors };
  fs.writeFileSync(path.join(output, "acceptance.json"), JSON.stringify(result, null, 2) + "\n");
  console.log(JSON.stringify(result));
} finally {
  await browser.close();
}
