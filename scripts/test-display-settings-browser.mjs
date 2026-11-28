#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const output = path.resolve("docs/screenshots/display-settings-x86");
fs.mkdirSync(output, { recursive: true });
const report = { checks: [], browserErrors: [] };
const browser = await chromium.launch({ channel: "chrome", headless: true });
let context, saved;
let csrf = "";
const api = async (endpoint, body, method = body === undefined ? "GET" : "POST") => {
  const response = await context.request.fetch(base + "/api" + endpoint, { method, headers: { Origin: origin, "X-CSRF-Token": csrf, "Idempotency-Key": crypto.randomUUID() }, data: body });
  if (!response.ok()) throw new Error(`${method} ${endpoint}: ${response.status()}`);
  return response.json();
};
try {
  context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  csrf = (await login.json()).csrf;
  saved = await api("/notification-settings");
  const page = await context.newPage();
  page.on("pageerror", (error) => report.browserErrors.push(error.message));
  page.on("console", (message) => { if (message.type() === "error" && !message.text().startsWith("Failed to load resource:")) report.browserErrors.push(message.text()); });
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "面板设置", exact: true }).click();
  await page.getByRole("heading", { name: "面板设置", exact: true }).waitFor();
  await page.getByRole("navigation", { name: "面板设置分类" }).getByRole("button", { name: "通知设置" }).click();
  await page.getByRole("heading", { name: "站内通知" }).waitFor();
  const retention = page.getByRole("spinbutton", { name: "已读通知保留天数" });
  await retention.fill(String(saved.retention_days === 90 ? 91 : 90));
  await page.getByRole("button", { name: "取消修改" }).click();
  if (await retention.inputValue() !== String(saved.retention_days)) throw new Error("cancel did not restore saved settings");
  report.checks.push("notification tab loaded persisted policy and cancel restored the draft");
  await retention.fill(String(saved.retention_days === 90 ? 91 : 90));
  await page.getByRole("button", { name: "保存设置" }).click();
  await page.getByText(`配置版本 ${saved.revision + 1}`).waitFor();
  const updated = await api("/notification-settings");
  if (updated.retention_days === saved.retention_days) throw new Error("policy change was not persisted");
  await api("/notification-settings", { ...saved, revision: updated.revision }, "PUT");
  report.checks.push("notification tab saved policy to the API and restored its original value");

  await page.getByRole("button", { name: "主题与显示", exact: true }).first().click();
  await page.getByRole("button", { name: "深色主题" }).click();
  if (!(await page.evaluate(() => document.documentElement.classList.contains("dark") && localStorage.getItem("panel-theme") === "dark"))) throw new Error("dark theme was not applied or persisted");
  const darkCard = await page.locator(".theme-settings-card").evaluate((el) => getComputedStyle(el).backgroundColor);
  if (darkCard !== "rgb(32, 44, 58)") throw new Error(`dark card background unexpected: ${darkCard}`);
  await page.screenshot({ path: path.join(output, "dark-settings.png"), animations: "disabled" });
  report.checks.push("top-bar theme control applied a real dark palette");
  for (const [key, label] of [["sites", "网站"], ["databases", "数据库"], ["files", "文件"], ["monitor", "监控"]]) {
    await page.locator("nav").getByRole("button", { name: label, exact: true }).click();
    await page.locator(".page-heading h1").waitFor();
    await page.screenshot({ path: path.join(output, `dark-${key}.png`), animations: "disabled" });
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    if (overflow > 1) throw new Error(`${key} dark overflow ${overflow}`);
  }
  report.checks.push("dark website, database, file and monitor pages had no horizontal overflow");
  await page.reload();
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  if (!(await page.evaluate(() => document.documentElement.classList.contains("dark")))) throw new Error("dark theme did not survive reload");
  report.checks.push("theme preference survived a full browser reload");
  await page.locator("nav").getByRole("button", { name: "面板设置", exact: true }).click();
  await page.getByRole("button", { name: "主题与显示", exact: true }).first().click();
  await page.getByRole("button", { name: "浅色主题" }).click();
  if (await page.evaluate(() => document.documentElement.classList.contains("dark"))) throw new Error("light theme was not restored");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1) throw new Error(`desktop overflow ${overflow}`);
  await page.screenshot({ path: path.join(output, "light-settings.png"), animations: "disabled" });
  report.checks.push("reference light theme was restored without desktop overflow");
  if (report.browserErrors.length) throw new Error(JSON.stringify(report.browserErrors));
  report.overflow = overflow;
  fs.writeFileSync(path.join(output, "display-settings-browser-acceptance.json"), JSON.stringify(report, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, checks: report.checks.length, overflow }));
} finally {
  try {
    if (saved) {
      const current = await api("/notification-settings");
      if (current.retention_days !== saved.retention_days) await api("/notification-settings", { ...saved, revision: current.revision }, "PUT");
    }
  } catch (error) { console.error("cleanup", String(error)); }
  await browser.close();
}
