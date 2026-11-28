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
  if (!login.ok()) throw new Error(`login HTTP ${login.status()}`);
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  const nav = page.locator("nav");
  stage = "open store and Nginx manager";
  await nav.getByRole("button", { name: "软件商店", exact: true }).click();
  const card = name => page.locator("article.runtime-card").filter({ has: page.getByRole("heading", { name, exact: true }) });
  await card("Nginx").getByRole("button", { name: "版本管理" }).click();
  const dialog = page.getByRole("dialog", { name: "Nginx · 版本管理" });
  await dialog.getByText("精确版本独立安装并存", { exact: false }).waitFor();
  stage = "inspect parallel Nginx versions";
  await dialog.locator(".el-select__wrapper").click();
  if (await page.getByRole("option", { name: /1\.30\.4|1\.31\.5/ }).count() < 2) throw new Error("Nginx parallel versions missing from manager");
  await dialog.getByRole("button", { name: "关闭", exact: true }).last().click();
  stage = "Nginx settings navigation";
  await card("Nginx").getByRole("button", { name: "设置" }).click();
  await page.getByRole("heading", { name: "网站管理" }).waitFor();
  await nav.getByRole("button", { name: "软件商店", exact: true }).click();
  stage = "MySQL settings navigation";
  await card("MySQL").getByRole("button", { name: "设置" }).click();
  await page.getByRole("heading", { name: "数据库管理" }).waitFor();
  await nav.getByRole("button", { name: "软件商店", exact: true }).click();
  stage = "PHP settings dialog";
  await card("PHP").getByRole("button", { name: "设置" }).click();
  await page.getByRole("dialog", { name: /PHP.*扩展/ }).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (errors.length || overflow > 1) throw new Error(`browser errors ${errors.length}, mobile overflow ${overflow}`);
  console.log(JSON.stringify({ ok: true, nginxParallelVersions: true, settingsNavigation: ["nginx", "mysql", "php"], mobileOverflow: overflow }));
} catch (error) {
  console.error(`runtime card action check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
