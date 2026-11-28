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
  const runtimeResponse = await context.request.get(base + "/api/runtimes", { headers: { Origin: origin } });
  if (!runtimeResponse.ok()) throw new Error(`runtime catalog ${runtimeResponse.status()}`);
  const runtimeData = await runtimeResponse.json();
  const installedMySQL = runtimeData.installed.filter(item => item.family === "mysql" && item.status === "installed");
  if (!installedMySQL.some(item => item.id.startsWith("mysql-8.0")) || !installedMySQL.some(item => item.id.startsWith("mysql-8.4"))) throw new Error("x86 fixture lacks both installed MySQL versions");
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  let only80 = true;
  await page.route("**/api/**", async route => {
    const response = await route.fetch({ headers: { ...route.request().headers(), origin } });
    if (only80 && route.request().url().endsWith("/api/runtimes")) {
      const data = await response.json();
      data.installed = data.installed.filter(item => item.family !== "mysql" || item.id.startsWith("mysql-8.0"));
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(data) });
    } else await route.fulfill({ response });
  });
  const nav = name => page.locator("nav").getByRole("button", { name, exact: true });
  const mysqlDialog = page.getByRole("dialog", { name: "创建 MySQL 实例" });
  const selectedVersion = () => mysqlDialog.locator('[aria-label="实例 MySQL 版本"]').evaluate(el => el.closest(".el-select")?.innerText || "");
  stage = "only MySQL 8.0 installed";
  await page.goto(base);
  await nav("数据库").click();
  await page.getByRole("button", { name: "创建实例", exact: true }).first().click();
  await mysqlDialog.waitFor();
  await mysqlDialog.getByText("MySQL 版本", { exact: true }).waitFor();
  if (!(await selectedVersion()).startsWith("8.0")) throw new Error(`uninstalled default selected: ${await selectedVersion()}, input=${(await mysqlDialog.locator('[aria-label="实例 MySQL 版本"]').evaluate(el => el.outerHTML)).slice(0, 500)}, dialog=${(await mysqlDialog.innerHTML()).slice(0, 900)}`);
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1) throw new Error(`mobile MySQL version dialog overflow ${overflow}`);
  await page.screenshot({ path: "docs/screenshots/reference-pages/mysql-version-default-mobile.png", animations: "disabled" });
  stage = "both MySQL versions installed";
  only80 = false;
  await page.setViewportSize({ width: 1680, height: 945 });
  await page.reload();
  await nav("数据库").click();
  await page.getByRole("button", { name: "创建实例", exact: true }).first().click();
  await mysqlDialog.waitFor();
  await mysqlDialog.getByText("MySQL 版本", { exact: true }).waitFor();
  if (!(await selectedVersion()).startsWith("8.4")) throw new Error(`preferred LTS not selected: ${await selectedVersion()}`);
  await page.keyboard.press("Escape");
  stage = "software store release version";
  await nav("软件商店").click();
  const panelCard = page.locator(".panel-runtime-card");
  await panelCard.waitFor();
  if (!(await panelCard.innerText()).includes("0.1.0-dev.179")) throw new Error("software card shows stale panel version");
  if (errors.length) throw new Error(errors.join("; "));
  console.log(JSON.stringify({ ok: true, only80Default: true, preferred84: true, actualRelease: "0.1.0-dev.179", mobileOverflow: overflow, browserErrors: 0 }));
} catch (error) {
  console.error(`runtime version defaults failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
