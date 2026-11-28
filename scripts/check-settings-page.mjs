#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page, context, csrf = "", savedNotification, stage = "login";
const notificationSettings = async (body) => {
  const response = await context.request.fetch(base + "/api/notification-settings", { method: body ? "PUT" : "GET", headers: { Origin: origin, "X-CSRF-Token": csrf }, data: body });
  if (!response.ok()) throw new Error(`notification settings ${response.status()}`);
  return response.json();
};
try {
  context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error("login failed");
  csrf = (await login.json()).csrf;
  const overviewResponse = await context.request.get(base + "/api/overview", { headers: { Origin: origin } });
  if (!overviewResponse.ok()) throw new Error(`overview ${overviewResponse.status()}`);
  const overview = await overviewResponse.json();
  savedNotification = await notificationSettings();
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  stage = "navigate";
  await page.locator("nav").getByRole("button", { name: "面板设置", exact: true }).click();
  await page.getByRole("textbox", { name: "管理域名" }).waitFor();
  if (process.env.PANEL_EXPECTED_VERSION) await page.locator(".system-info-card").getByText(`v${process.env.PANEL_EXPECTED_VERSION}`, { exact: true }).waitFor();
  const shownServerTime = await page.locator(".system-info-card dt").filter({ hasText: "服务器时间" }).locator("xpath=following-sibling::dd[1]").innerText();
  if (!Number.isFinite(Date.parse(shownServerTime)) || Math.abs(Date.parse(shownServerTime) - Date.parse(overview.sampled_at)) > 60000) throw new Error("server time differs from overview sample");
  stage = "basic fields";
  await page.getByRole("spinbutton", { name: "面板 HTTPS 端口" }).waitFor();
  for (const name of ["面板监听地址", "默认语言", "界面时区", "基本设置当前密码", "基本设置新密码", "基本设置确认密码"]) {
    stage = `field ${name}`;
    await page.getByRole("textbox", { name }).waitFor();
  }
  await page.locator(".access-advanced summary").click();
  stage = "advanced";
  await page.getByRole("textbox", { name: "允许访问的 IP 网段" }).waitFor();
  await page.getByRole("button", { name: "预览 Nginx 配置" }).click();
  await page.getByText("面板入口配置预览").waitFor();
  await page.getByRole("button", { name: "我已检查" }).click();
  await page.getByRole("dialog", { name: "面板入口配置预览" }).waitFor({ state: "hidden" });
  stage = "notification switches";
  if (await page.getByRole("button", { name: "更新账户信息" }).last().isEnabled()) throw new Error("blank password form should be disabled");
  for (const [index, label, key] of [[0, "任务失败通知", "schedule_failures"], [1, "资源异常告警", "monitor_alerts"]]) {
    stage = `notification ${label}`;
    const toggle = page.locator(".access-mini-card").nth(1).locator(".el-switch").nth(index);
    await Promise.all([page.waitForResponse(response => response.url().endsWith("/api/notification-settings") && response.request().method() === "PUT"), toggle.click()]);
    if ((await notificationSettings())[key] === savedNotification[key]) throw new Error(`${label} did not persist`);
    await Promise.all([page.waitForResponse(response => response.url().endsWith("/api/notification-settings") && response.request().method() === "PUT"), toggle.click()]);
    if ((await notificationSettings())[key] !== savedNotification[key]) throw new Error(`${label} did not restore`);
  }
  if (errors.length) throw new Error(errors.join("; "));
  console.log(JSON.stringify({ ok: true, basicFields: 7, advanced: true, preview: true, passwordGuard: true, notificationSwitches: 2, releaseVersion: process.env.PANEL_EXPECTED_VERSION || "unchecked", serverSampleTime: true }));
} catch (error) {
  console.error(`settings page check failed at ${stage}: ` + String(error).split("\n")[0]);
  process.exitCode = 1;
} finally {
  if (savedNotification && context) {
    try {
      const current = await notificationSettings();
      if (current.schedule_failures !== savedNotification.schedule_failures || current.monitor_alerts !== savedNotification.monitor_alerts)
        await notificationSettings({ ...savedNotification, revision: current.revision });
    } catch (error) { console.error("notification restore failed: " + String(error).split("\n")[0]); process.exitCode = 1; }
  }
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
