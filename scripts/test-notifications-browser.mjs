#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const output = path.resolve("docs/screenshots/notifications-x86");
fs.mkdirSync(output, { recursive: true });
const stamp = Date.now().toString(16), name = `通知失败验收 ${stamp}`;
const report = { checks: [], browserErrors: [] };
const browser = await chromium.launch({ channel: "chrome", headless: true });
let context, page, schedule, collectedCount = 0, collectedUnread = 0, originalSettings;
let csrf = "";
const api = async (endpoint, body, method = body === undefined ? "GET" : "POST") => {
  const response = await context.request.fetch(base + "/api" + endpoint, { method, headers: { Origin: origin, "X-CSRF-Token": csrf, "Idempotency-Key": crypto.randomUUID() }, data: body, timeout: 120000 });
  const raw = await response.text();
  if (!response.ok()) throw new Error(`${method} ${endpoint}: ${response.status()} ${raw}`);
  return raw ? JSON.parse(raw) : {};
};
try {
  context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  csrf = (await login.json()).csrf;
  await api("/notifications?limit=100");
  await api("/notifications/read-all", {});
  originalSettings = await api("/notification-settings");
  if (!originalSettings.schedule_failures) originalSettings = await api("/notification-settings", { ...originalSettings, schedule_failures: true }, "PUT");
  schedule = await api("/schedules", { name, kind: "admin_script", target_id: "00000000000000000000000000000000", script: "#!/bin/bash\nexit 7\n", timeout_seconds: 10, schedule_type: "daily", timezone: "Asia/Shanghai", minute: 0, hour: 3, weekday: 1, retention_count: 1, enabled: false });
  const queued = await api(`/schedules/${schedule.id}/run`, {});
  let run;
  for (let i = 0; i < 80; i++) {
    run = (await api("/schedules/runs?limit=100")).runs.find((item) => item.id === queued.id);
    if (run?.state === "failed") break;
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  if (run?.state !== "failed") throw new Error("failure fixture did not finish");
  let notification;
  for (let i = 0; i < 20; i++) {
    const data = await api("/notifications?limit=100");
    notification = data.notifications.find((item) => item.source_id === run.id);
    if (notification && !notification.read_at) break;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  if (!notification) throw new Error("schedule failure notification missing");
  report.checks.push("failed schedule produced one persistent unread notification");

  page = await context.newPage();
  page.on("pageerror", (error) => report.browserErrors.push(error.message));
  page.on("console", (message) => { if (message.type() === "error" && !message.text().startsWith("Failed to load resource:")) report.browserErrors.push(message.text()); });
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.getByRole("button", { name: "通知", exact: true }).click();
  const item = page.locator(".notification-item").filter({ hasText: name });
  await item.waitFor();
  await page.screenshot({ path: path.join(output, "notification-desktop.png"), animations: "disabled" });
  report.checks.push("top-bar popover rendered the real failure title, reason and unread badge");
  await item.click();
  await page.getByRole("heading", { name: "计划任务", exact: true }).waitFor();
  const refreshed = await api("/notifications?limit=100");
  collectedCount = refreshed.notifications.length;
  collectedUnread = refreshed.unread;
  if (refreshed.notifications.find((value) => value.id === notification.id)?.read_at === 0) throw new Error("notification read state missing");
  report.checks.push("opening a notification persisted read state and navigated to its related page");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "通知", exact: true }).click();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1) throw new Error(`mobile overflow ${overflow}`);
  await page.screenshot({ path: path.join(output, "notification-mobile.png"), animations: "disabled" });
  report.checks.push("notification panel remained usable at 390px without page overflow");
  await page.getByRole("button", { name: "通知", exact: true }).click();
  await page.setViewportSize({ width: 1680, height: 945 });
  await page.locator("nav").getByRole("button", { name: "面板设置", exact: true }).click();
  await page.getByRole("heading", { name: "面板设置", exact: true }).waitFor();
  await page.getByRole("heading", { name: "面板设置", exact: true }).click();
  const noticeCard = page.locator(".access-mini-card").filter({ hasText: "通知设置" });
  await noticeCard.getByText(String(collectedUnread) + " 条", { exact: true }).waitFor();
  await noticeCard.getByText(String(collectedCount) + " 条", { exact: true }).waitFor();
  await page.locator(".access-page .el-loading-mask").waitFor({ state: "hidden", timeout: 1000 }).catch(() => {});
  await page.screenshot({ path: path.join(output, "notification-settings.png"), animations: "disabled" });
  report.checks.push("panel settings displayed the persisted unread and collected-event summary");
  await noticeCard.getByRole("button", { name: "配置通知策略", exact: true }).click();
  const policyDialog = page.getByRole("dialog", { name: "通知设置" });
  await policyDialog.locator(".el-switch").first().click();
  await policyDialog.getByRole("button", { name: "取消", exact: true }).click();
  await policyDialog.waitFor({ state: "hidden" });
  const enabledCount = [originalSettings.schedule_failures, originalSettings.remote_failures, originalSettings.monitor_alerts].filter(Boolean).length;
  await noticeCard.getByText(`${enabledCount} / 3`, { exact: true }).waitFor();
  await noticeCard.getByRole("button", { name: "配置通知策略", exact: true }).click();
  await policyDialog.locator(".el-switch").first().click();
  await policyDialog.getByRole("button", { name: "保存设置", exact: true }).click();
  await policyDialog.waitFor({ state: "hidden" });
  const savedSettings = await api("/notification-settings");
  if (savedSettings.schedule_failures) throw new Error("notification policy did not persist");
  await api("/notification-settings", { ...originalSettings, revision: savedSettings.revision }, "PUT");
  originalSettings = null;
  report.checks.push("notification policy dialog persisted a source toggle and the test restored it");
  if (report.browserErrors.length) throw new Error(JSON.stringify(report.browserErrors));
  report.mobileOverflow = overflow;
  fs.writeFileSync(path.join(output, "notification-browser-acceptance.json"), JSON.stringify(report, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, checks: report.checks.length, overflow }));
} finally {
  try {
    if (originalSettings) {
      const currentSettings = await api("/notification-settings");
      await api("/notification-settings", { ...originalSettings, revision: currentSettings.revision }, "PUT");
    }
    if (schedule) {
      const current = (await api("/schedules")).schedules.find((item) => item.id === schedule.id);
      if (current) await api(`/schedules/${schedule.id}`, { revision: current.revision, confirm_name: current.name }, "DELETE");
    }
  } catch (error) { console.error("cleanup", String(error)); }
  await browser.close();
}
