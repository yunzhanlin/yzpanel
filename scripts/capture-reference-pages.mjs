#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(
  fs.readFileSync(
    process.env.PANEL_ACCESS_FILE ||
      "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json",
    "utf8",
  ),
);
const output = path.resolve("docs/screenshots/reference-pages");
fs.mkdirSync(output, { recursive: true });

const pages = [
  ["databases", "数据库", "数据库管理"],
  ["panel-access", "面板设置", "面板设置"],
  ["terminal", "终端", "在线终端"],
  ["monitor", "监控", "系统监控"],
  ["schedules", "计划任务", "计划任务"],
  ["runtimes", "软件商店", "软件商店"],
  ["security", "安全", "安全中心"],
  ["files", "文件", "文件管理"],
  ["sites", "网站", "网站管理"],
];
const report = { viewport: "1680x945", pages: [], browserErrors: [] };
async function verifyStructure(page, key) {
  const required = {
    databases: ["数据库总数", "MySQL 实例", "创建数据库"],
    "panel-access": ["基本设置", "管理员账户", "安全设置", "通知设置", "主题与显示", "系统信息", "帮助说明"],
    terminal: ["会话列表", "当前环境信息", "快捷操作", "常用命令"],
    monitor: ["CPU 使用率", "内存使用趋势", "磁盘 IO", "网络速率", "进程排行", "最近监控告警"],
    schedules: ["任务列表", "执行记录", "执行结果统计"],
    runtimes: ["安装队列", "常用组合推荐", "热门软件排行"],
    security: ["防火墙规则", "IP 封禁（Fail2ban）", "SSH 安全设置", "安全建议"],
    files: ["目录结构", "托管网站目录", "文件信息", "快捷操作"],
    sites: ["网站总数", "运行中", "站点列表"],
  }[key];
  for (const text of required) await page.getByText(text, { exact: false }).first().waitFor();
  if (key === "runtimes") {
    if ((await page.locator("article.runtime-card").count()) !== 9) throw new Error("runtime card count");
    if ((await page.locator(".bundle-item").count()) !== 5) throw new Error("bundle item count");
  }
  return required.length + (key === "runtimes" ? 2 : 0);
}
const browser = await chromium.launch({ channel: "chrome", headless: true });
let activePage;
try {
  const context = await browser.newContext({
    viewport: { width: 1680, height: 945 },
    deviceScaleFactor: 1,
  });
  const page = await context.newPage();
  activePage = page;
  page.setDefaultTimeout(30000);
  const login = await context.request.post(base + "/api/login", {
    headers: { Origin: origin },
    data: { username: access.username, password: access.password },
  });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  await page.route("**/api/**", async (route) => {
    const response = await route.fetch({
      headers: { ...route.request().headers(), origin },
    });
    await route.fulfill({ response });
  });
  page.on("pageerror", (error) => report.browserErrors.push(error.message));
  page.on("console", (message) => {
    if (
      message.type() === "error" &&
      !message.text().startsWith("Failed to load resource:")
    )
      report.browserErrors.push(message.text());
  });
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  for (const [key, nav, title] of pages) {
    await page.locator("nav").getByRole("button", { name: nav, exact: true }).click();
    await page.getByRole("heading", { name: title, exact: true }).first().waitFor();
    await page.waitForTimeout(300);
    await page.waitForFunction(() => ![...document.querySelectorAll(".el-loading-mask")].some(el => getComputedStyle(el).display !== "none" && getComputedStyle(el).visibility !== "hidden"), undefined, { timeout: 60000 });
    if (key === "databases") {
      await page.waitForFunction(() => document.querySelector(".database-distribution-ring strong")?.textContent?.trim() !== "0 B" && !document.querySelector(".database-chart-legend")?.textContent?.includes("—"), undefined, { timeout: 60000 });
    }
    if (key === "monitor") {
      await page.locator(".cpu-chart-card path[fill='url(#monitor-cpu-fill)']").waitFor({ timeout: 60000 });
      await page.waitForFunction(() => !document.querySelector(".monitor-process-empty"), undefined, { timeout: 60000 });
    }
    let terminalConnected = false;
    if (key === "terminal") {
      await page.getByRole("button", { name: "新增终端会话" }).click();
      const dialog = page.getByRole("dialog", { name: "授权受限终端" });
      await dialog.waitFor();
      await dialog.locator("input").first().fill(access.password);
      await dialog.getByRole("button", { name: "验证并连接" }).click();
      await page.locator(".xterm-helper-textarea").waitFor();
      terminalConnected = true;
      await page.locator(".xterm-helper-textarea").focus();
      await page.keyboard.type("pwd; ls -la; id; systemctl status nginx --no-pager; df -h; free -m");
      await page.keyboard.press("Enter");
      await page.locator(".xterm-rows").getByText("panel-task", { exact: false }).first().waitFor();
      await page.locator(".xterm-rows").getByText("Swap:", { exact: false }).last().waitFor({ timeout: 20000 });
    }
    const checks = await verifyStructure(page, key);
    const metrics = await page.evaluate(() => ({
      overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      bodyHeight: document.body.scrollHeight,
      viewportHeight: window.innerHeight,
    }));
    if (metrics.overflow > 1) throw new Error(`${key} overflow ${metrics.overflow}`);
    await page.screenshot({
      path: path.join(output, `${key}.png`),
      animations: "disabled",
    });
    report.pages.push({ key, checks, ...metrics });
    if (terminalConnected) {
      await page.getByRole("button", { name: "断开连接" }).click();
      await page.getByText("终端会话尚未连接").waitFor();
    }
  }
  if (report.browserErrors.length)
    throw new Error(JSON.stringify(report.browserErrors));
  fs.writeFileSync(
    path.join(output, "capture-report.json"),
    JSON.stringify(report, null, 2) + "\n",
  );
  console.log(JSON.stringify({ ok: true, pages: report.pages.length }));
  await page.unrouteAll({ behavior: "ignoreErrors" });
} finally {
  try {
    const disconnect = activePage?.getByRole("button", { name: "断开连接" });
    if (disconnect && await disconnect.count()) await disconnect.click({ timeout: 3000 });
  } catch { /* The restricted PTY also has an idle timeout if the browser has already closed. */ }
  await activePage?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
