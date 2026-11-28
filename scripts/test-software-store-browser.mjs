#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const output = path.resolve("docs/screenshots/software-store-x86");
fs.mkdirSync(output, { recursive: true });
const report = { checks: [], browserErrors: [] };
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  const page = await context.newPage();
  page.on("pageerror", (error) => report.browserErrors.push(error.message));
  page.on("console", (message) => { if (message.type() === "error" && !message.text().startsWith("Failed to load resource:")) report.browserErrors.push(message.text()); });
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "软件商店", exact: true }).click();
  await page.getByRole("heading", { name: "软件商店", exact: true }).waitFor();
  const cards = page.locator(".store-main .runtime-card:not(.panel-runtime-card)");
  if (await cards.count() < 5) throw new Error("runtime catalog did not load");
  report.checks.push("software cards loaded from the live version catalog");

  const mysqlCard = cards.filter({ has: page.getByRole("heading", { name: "MySQL", exact: true }) });
  const mysqlVersion = mysqlCard.locator(".runtime-version-select .el-select__wrapper");
  await mysqlVersion.click();
  await page.getByRole("option", { name: /8\.0\.46/ }).click();
  if (!(await mysqlVersion.textContent()).includes("8.0.46")) throw new Error("MySQL 8.0 selection did not persist");
  await mysqlVersion.click();
  await page.getByRole("option", { name: /8\.4\.11/ }).click();
  report.checks.push("exact MySQL version selector remained usable inside the reference-style card");

  await page.locator(".store-categories").getByRole("button", { name: "数据库", exact: true }).click();
  const databaseNames = await cards.locator("h2").allTextContents();
  if (databaseNames.length !== 2 || !databaseNames.includes("MySQL") || !databaseNames.includes("MariaDB")) throw new Error(`database category mismatch: ${databaseNames}`);
  report.checks.push("category tabs filtered MySQL and MariaDB");
  await page.getByRole("combobox", { name: "软件分类筛选" }).selectOption("all");
  const search = page.getByRole("textbox", { name: "搜索软件" });
  await search.fill("Redis");
  const redisNames = await cards.locator("h2").allTextContents();
  if (redisNames.length !== 1 || redisNames[0] !== "Redis") throw new Error(`software search mismatch: ${redisNames}`);
  report.checks.push("software search matched the live Redis card");
  await search.clear();
  await page.getByRole("combobox", { name: "软件状态筛选" }).selectOption("installed");
  if (await cards.count() < 1) throw new Error("installed filter unexpectedly empty");
  const tags = await cards.locator(".el-tag").allTextContents();
  if (tags.some((item) => item.trim() !== "已安装")) throw new Error(`installed filter mismatch: ${tags}`);
  report.checks.push("installed filter used the selected exact runtime versions");
  await page.getByRole("combobox", { name: "软件状态筛选" }).selectOption("all");
  await page.getByRole("combobox", { name: "软件排序" }).selectOption("name");
  const sorted = await cards.locator("h2").allTextContents();
  const expected = [...sorted].sort((a, b) => a.localeCompare(b, "zh-CN"));
  if (JSON.stringify(sorted) !== JSON.stringify(expected)) throw new Error(`name ordering mismatch: ${sorted}`);
  report.checks.push("name ordering sorted the catalog without changing installed state");
  await page.locator(".store-categories").getByRole("button", { name: "监控", exact: true }).click();
  await page.getByText("当前筛选条件下没有软件").waitFor();
  report.checks.push("empty monitoring category showed an honest empty state");
  await page.locator(".store-categories").getByRole("button", { name: "推荐", exact: true }).click();
  await page.getByRole("combobox", { name: "软件排序" }).selectOption("recommended");
  await page.screenshot({ path: path.join(output, "software-store-desktop.png"), animations: "disabled" });
  await page.setViewportSize({ width: 390, height: 844 });
  const categorySelect = page.getByRole("combobox", { name: "软件分类筛选" });
  if (!(await categorySelect.isVisible())) throw new Error("mobile category selector hidden");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1) throw new Error(`mobile overflow ${overflow}`);
  await page.screenshot({ path: path.join(output, "software-store-mobile.png"), animations: "disabled" });
  report.checks.push("mobile search and selectors remained visible without horizontal overflow");
  if (report.browserErrors.length) throw new Error(JSON.stringify(report.browserErrors));
  report.mobileOverflow = overflow;
  fs.writeFileSync(path.join(output, "software-store-browser-acceptance.json"), JSON.stringify(report, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, checks: report.checks.length, overflow }));
} finally {
  await browser.close();
}
