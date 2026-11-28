#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
const report = { checks: [], geometry: {}, browserErrors: [] };
let activePage;
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const page = await context.newPage();
  activePage = page;
  page.on("pageerror", (error) => report.browserErrors.push(error.message));
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: access });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  await page.route("**/api/**", async (route) => {
    const response = await route.fetch({ headers: { ...route.request().headers(), origin } });
    await route.fulfill({ response });
  });
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "数据库", exact: true }).click();
  await page.getByRole("heading", { name: "数据库管理" }).waitFor();
  await page.locator(".database-items-table .el-table__body tr").first().waitFor();
  const db = await page.evaluate(() => {
    const rect = (selector) => { const r = document.querySelector(selector)?.getBoundingClientRect(); return r && { top: Math.round(r.top), bottom: Math.round(r.bottom), height: Math.round(r.height) }; };
    const row = document.querySelector(".database-items-table .el-table__body tr");
    const cell = row.querySelector("td");
    const button = row.querySelector(".el-button");
    return { table: rect(".database-items-section"), row: rect(".database-items-table .el-table__body tr"), analytics: rect(".database-analytics"), rowStyle: { height: getComputedStyle(row).height, inlineStyle: row.getAttribute("style"), cellPadding: getComputedStyle(cell).padding, buttonHeight: getComputedStyle(button).height, tableHeight: getComputedStyle(row.closest("table")).height, tableInlineStyle: row.closest("table").getAttribute("style"), tbodyHeight: getComputedStyle(row.parentElement).height, cellHeights: [...row.querySelectorAll("td")].map((td) => ({ outer: Math.round(td.getBoundingClientRect().height), inner: Math.round(td.querySelector(".cell").getBoundingClientRect().height) })) }, overflow: document.documentElement.scrollWidth - window.innerWidth };
  });
  report.geometry.databases = db;
  if (db.overflow > 1 || db.analytics.bottom > 945 || db.row.height > 40) throw new Error(`database density ${JSON.stringify(db)}`);
  report.checks.push("database table and three statistics cards begin in the 945px first screen");
  await page.locator(".database-items-table .el-table__body tr").first().getByRole("button", { name: "备份", exact: true }).waitFor();
  report.checks.push("compact database row retains its backup action");
  await page.locator("nav").getByRole("button", { name: "计划任务", exact: true }).click();
  await page.getByRole("heading", { name: "计划任务" }).waitFor();
  await page.locator(".run-history .el-table__body tr").first().waitFor();
  const schedule = await page.evaluate(() => {
    const history = document.querySelector(".run-history").getBoundingClientRect();
    const stats = document.querySelector(".run-statistics").getBoundingClientRect();
    return { historyBottom: Math.round(history.bottom), statsBottom: Math.round(stats.bottom), visibleRows: document.querySelectorAll(".run-history .el-table__body tr").length, overflow: document.documentElement.scrollWidth - window.innerWidth };
  });
  report.geometry.schedules = schedule;
  if (schedule.overflow > 1 || schedule.historyBottom > 945 || schedule.statsBottom > 945 || schedule.visibleRows > 5) throw new Error(`schedule density ${JSON.stringify(schedule)}`);
  report.checks.push("scheduled run history shows at most five records beside statistics in first screen");
  if (await page.getByRole("button", { name: "下一页" }).count()) {
    await page.getByRole("button", { name: "下一页" }).click();
    if (!(await page.getByText("2 /", { exact: false }).count())) throw new Error("schedule history pagination did not advance");
    report.checks.push("run history pagination reaches older records");
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("heading", { name: "计划任务" }).waitFor();
  if (await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth) > 1) throw new Error("schedule mobile horizontal overflow");
  report.checks.push("schedule history remains accessible at 390px without horizontal overflow");
  await page.setViewportSize({ width: 1680, height: 945 });
  await page.locator("nav").getByRole("button", { name: "数据库", exact: true }).click();
  await page.getByRole("heading", { name: "数据库管理" }).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  if (await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth) > 1) throw new Error("database mobile horizontal overflow");
  await page.getByText("数据库使用情况", { exact: true }).waitFor();
  report.checks.push("database statistics remain accessible at 390px without horizontal overflow");
  if (report.browserErrors.length) throw new Error(JSON.stringify(report.browserErrors));
  const output = path.resolve("docs/screenshots/reference-pages/density-acceptance.json");
  fs.writeFileSync(output, JSON.stringify(report, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, checks: report.checks.length, geometry: report.geometry }));
  await page.unrouteAll({ behavior: "ignoreErrors" });
} finally {
  await activePage?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
