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
const output = path.resolve(
  process.env.PANEL_SFTP_BROWSER_OUTPUT || "docs/screenshots/sftp-x86",
);
fs.mkdirSync(output, { recursive: true });
const report = { checks: [], browserErrors: [] };
const browser = await chromium.launch({ channel: "chrome", headless: true });
let account = "";
try {
  const context = await browser.newContext({
    viewport: { width: 1680, height: 945 },
    extraHTTPHeaders: { Origin: origin },
  });
  const page = await context.newPage();
  page.on("pageerror", (error) => report.browserErrors.push(error.message));
  page.on("console", (message) => {
    if (
      message.type() === "error" &&
      !message.text().startsWith("Failed to load resource:")
    )
      report.browserErrors.push(message.text());
  });
  page.on("response", (response) => {
    const url = new URL(response.url());
    const expectedBootstrap = url.pathname === "/api/me" && response.status() === 401;
    const expectedIcon = url.pathname === "/favicon.ico" && response.status() === 404;
    if (response.status() >= 400 && !expectedBootstrap && !expectedIcon)
      report.browserErrors.push(`${response.status()} ${url.pathname}`);
  });
  await page.goto(base);
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "文件", exact: true }).click();
  await page.getByRole("heading", { name: "文件管理", exact: true }).waitFor();
  await page.getByRole("button", { name: "SFTP 账户", exact: true }).first().click();
  let dialog = page.getByRole("dialog", { name: "SFTP 账户" });
  await dialog.waitFor();
  await dialog.locator("[data-sftp-create]").click();
  await dialog.locator("[data-sftp-password]").waitFor({ timeout: 20000 });
  const row = dialog.locator("[data-sftp-user]").first();
  await row.waitFor();
  account = (await row.getAttribute("data-sftp-user")) || "";
  if (!/^psftp-[a-f0-9]{12}$/.test(account)) throw new Error("invalid rendered SFTP username");
  report.checks.push("desktop file page created a real SFTP account and showed the one-time password");

  await dialog.getByRole("button", { name: "关闭", exact: true }).click();
  await page.getByRole("button", { name: "SFTP 账户", exact: true }).first().click();
  dialog = page.getByRole("dialog", { name: "SFTP 账户" });
  await dialog.locator(`[data-sftp-user="${account}"]`).waitFor();
  if (await dialog.locator("[data-sftp-password]").count())
    throw new Error("one-time password was displayed again after reopening");
  report.checks.push("reopening the manager did not reveal the password again");
  await page.screenshot({
    path: path.join(output, "sftp-desktop-live.png"),
    animations: "disabled",
  });

  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  if (overflow > 1) throw new Error(`mobile horizontal overflow: ${overflow}px`);
  report.mobileOverflow = overflow;
  await dialog.locator(`[data-sftp-user="${account}"]`).waitFor();
  await page.screenshot({
    path: path.join(output, "sftp-mobile-live.png"),
    animations: "disabled",
    fullPage: true,
  });
  report.checks.push("mobile SFTP account layout rendered with no page overflow");

  await page.setViewportSize({ width: 1680, height: 945 });
  const accountRow = dialog.locator(`[data-sftp-user="${account}"]`);
  await accountRow.getByRole("button", { name: "删除", exact: true }).click();
  const confirm = page.getByRole("dialog", { name: "删除 SFTP 账户" });
  await confirm.locator("input").fill(account);
  await confirm.getByRole("button", { name: "永久删除" }).click();
  await accountRow.waitFor({ state: "detached", timeout: 20000 });
  report.checks.push("typed-username confirmation deleted the account from the UI");
  if (report.browserErrors.length)
    throw new Error(`browser errors: ${JSON.stringify(report.browserErrors)}`);
  fs.writeFileSync(
    path.join(output, "sftp-browser-acceptance.json"),
    JSON.stringify(report, null, 2) + "\n",
  );
  console.log(JSON.stringify({ ok: true, checks: report.checks.length, overflow }));
} finally {
  await browser.close();
}
