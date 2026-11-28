#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
let stage = "login";
let page, mobilePage;
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  stage = "real connection API";
  const response = await context.request.get(base + "/api/databases/connections", { headers: { Origin: origin } });
  if (!response.ok()) throw new Error(`connections ${response.status()}`);
  const connections = (await response.json()).connections;
  if (!Array.isArray(connections) || connections.length < 2 || connections.some(item => !Number.isInteger(item.clients) || item.clients < 0)) throw new Error("invalid live connection data");
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  stage = "dashboard browser";
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "数据库", exact: true }).click();
  await page.getByRole("heading", { name: "数据库连接统计" }).waitFor();
  await page.getByRole("heading", { name: "数据库使用情况" }).waitFor();
  await page.locator(".database-chart-legend").getByText("MySQL", { exact: false }).waitFor();
  await page.waitForFunction(() => document.querySelector(".database-distribution-ring strong")?.textContent?.trim() !== "0 B");
  stage = "open user menu";
  await page.getByRole("button", { name: "账户菜单" }).click();
  stage = "choose account";
  await page.getByRole("menuitem", { name: "账户设置" }).click();
  stage = "account page";
  await page.getByRole("heading", { name: "面板设置" }).waitFor();
  stage = "open logout menu";
  await page.getByRole("button", { name: "账户菜单" }).click();
  stage = "choose logout";
  await page.getByRole("menuitem", { name: "退出登录" }).click();
  stage = "login screen";
  await page.getByRole("button", { name: "进入工作台" }).waitFor();
  if (errors.length) throw new Error(errors.join("; "));
  const mobile = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const mobileLogin = await mobile.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!mobileLogin.ok()) throw new Error(`mobile login ${mobileLogin.status()}`);
  mobilePage = await mobile.newPage();
  await mobilePage.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  stage = "mobile navigation";
  await mobilePage.goto(base);
  await mobilePage.getByRole("button", { name: "展开导航" }).click();
  await mobilePage.locator("nav").getByRole("button", { name: "数据库", exact: true }).click();
  await mobilePage.getByRole("heading", { name: "数据库管理" }).waitFor();
  await mobilePage.waitForFunction(() => !document.querySelector(".sidebar")?.classList.contains("open"));
  await mobilePage.waitForTimeout(250);
  const overflow = await mobilePage.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1) {
    await mobilePage.screenshot({ path: "docs/screenshots/reference-pages/database-mobile-overflow.png", fullPage: true });
    const offenders = await mobilePage.evaluate(() => [...document.querySelectorAll("*")].filter(node => node.getBoundingClientRect().right > innerWidth + 2 && getComputedStyle(node).position !== "fixed").slice(0, 8).map(node => `${node.tagName.toLowerCase()}.${String(node.className).split(" ")[0]}`));
    throw new Error(`mobile horizontal overflow ${overflow}: ${offenders.join(",")}`);
  }
  console.log(JSON.stringify({ ok: true, connectionInstances: connections.length, liveCapacity: true, accountMenu: true, mobileOverflow: overflow }));
} catch (error) {
  console.error(`database dashboard check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await mobilePage?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
