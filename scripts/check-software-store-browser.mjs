#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { chromium } from "../web/node_modules/playwright-core/index.mjs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19100";
const origin = process.env.PANEL_ORIGIN || base;
let access;
if (process.env.PANEL_ACCESS_SSH_CONFIG) {
  const host = process.env.PANEL_ACCESS_SSH_HOST || "lima-panel-store-debian12";
  access = JSON.parse(execFileSync("ssh", ["-F", process.env.PANEL_ACCESS_SSH_CONFIG, host, "sudo", "cat", "/etc/panel/first-login.json"], { encoding: "utf8" }));
} else {
  access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/access.json", "utf8"));
}

const browser = await chromium.launch({ channel: "chrome", headless: true });
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
const errors = [];
page.on("pageerror", error => errors.push(error.message));
try {
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base, { waitUntil: "domcontentloaded" });
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await page.locator("nav").getByRole("button", { name: "软件商店", exact: true }).click();
  await page.getByRole("button", { name: "安全防护", exact: true }).click();
  const softwareResponse = await page.evaluate(async () => {
    const response = await fetch("/api/software");
    return { status: response.status, body: await response.text() };
  });
  if (softwareResponse.status !== 200) throw new Error(`software catalog HTTP ${softwareResponse.status}: ${softwareResponse.body}`);
  for (const name of ["Nginx 请求防火墙", "系统基线加固", "SSH 防入侵"]) {
    await page.getByText(name, { exact: true }).waitFor();
  }
  const securityApps = await page.locator(".security-runtime-card h2").allTextContents();
  const card = page.locator(".security-runtime-card", { hasText: "Nginx 请求防火墙" });
  await card.getByRole("button", { name: "安装", exact: true }).click();
  await page.getByRole("button", { name: "先看设置", exact: true }).click();
  await page.getByText("首版检查 URI", { exact: false }).waitFor();
  await page.getByRole("button", { name: "关闭", exact: true }).click();
  await page.getByLabel("软件分类筛选").selectOption("cache");
  const memcached = page.locator(".built-in-runtime-card", { hasText: "Memcached 缓存" });
  await memcached.getByText("Docker 应用模板", { exact: true }).waitFor();
  await memcached.getByText("可创建实例", { exact: true }).waitFor();
  await memcached.getByRole("button", { name: "创建 Docker 实例", exact: true }).click();
  await page.getByRole("dialog", { name: "创建 Compose 项目" }).waitFor();
  await page.getByText("Memcached 缓存 · memcached:1.6.45-alpine", { exact: true }).waitFor();
  const result = {
    categories: await page.locator(".store-categories button").allTextContents(),
    securityApps,
    memcachedTemplateDialog: await page.getByRole("dialog", { name: "创建 Compose 项目" }).isVisible(),
    pageErrors: errors,
  };
  if (errors.length) throw new Error(errors.join("; "));
  if (process.env.PANEL_SCREENSHOT) await page.screenshot({ path: process.env.PANEL_SCREENSHOT, fullPage: true, animations: "disabled" });
  console.log(JSON.stringify(result));
} finally {
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
