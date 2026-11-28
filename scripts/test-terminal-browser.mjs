#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:29101";
const access = JSON.parse(
  fs.readFileSync(
    process.env.PANEL_ACCESS_FILE ||
      "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json",
    "utf8",
  ),
);
const output = path.resolve(
  process.env.PANEL_TERMINAL_BROWSER_OUTPUT ||
    "docs/screenshots/terminal-x86",
);
fs.mkdirSync(output, { recursive: true });
const report = { checks: [], browserErrors: [] };
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 1680, height: 945 } });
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
  await page
    .locator("nav")
    .getByRole("button", { name: "终端", exact: true })
    .click();
  await page.locator(".terminal-page").waitFor();
  await page.getByRole("button", { name: "新建会话", exact: true }).first().click();
  const dialog = page.getByRole("dialog", { name: "授权受限终端" });
  await dialog.waitFor();
  const inputs = dialog.locator("input");
  await inputs.nth(0).fill(access.password);
  await dialog.getByRole("button", { name: "验证并连接" }).click();
  await page.locator(".xterm-rows").waitFor();
  await page.locator(".xterm-helper-textarea").focus();
  await page.keyboard.type("id; pwd; echo BROWSER_PTY_OK");
  await page.keyboard.press("Enter");
  await page.locator(".xterm-rows").getByText("BROWSER_PTY_OK", { exact: false }).last().waitFor({ timeout: 15000 });
  const terminalText = await page.locator(".xterm-rows").innerText();
  if (!terminalText.includes("panel-task") || !terminalText.includes("/var/lib/panel-tasks/work")) {
    throw new Error(`real terminal identity missing: ${terminalText}`);
  }
  report.checks.push("desktop authorization dialog opened a real xterm PTY");
  report.checks.push("browser keyboard input returned panel-task identity and work directory");
  await page.screenshot({
    path: path.join(output, "terminal-desktop-live.png"),
    animations: "disabled",
  });
  await page.getByRole("button", { name: "断开连接" }).click();
  await page.getByText("终端会话尚未连接").waitFor();
  report.checks.push("desktop disconnect returned to the empty state");

  await page.getByRole("button", { name: "Root 会话", exact: true }).first().click();
  const rootDialog = page.getByRole("dialog", { name: "授权 Root 终端" });
  await rootDialog.waitFor();
  const rootInputs = rootDialog.locator("input");
  await rootInputs.nth(0).fill(access.password);
  await rootInputs.nth(2).fill("ROOT");
  await rootDialog.getByRole("button", { name: "验证并连接" }).click();
  await page.locator(".xterm-rows").waitFor();
  await page.locator(".xterm-helper-textarea").focus();
  await page.keyboard.type("id -u; pwd; echo ROOT_BROWSER_OK");
  await page.keyboard.press("Enter");
  await page.locator(".xterm-rows").getByText("ROOT_BROWSER_OK", { exact: false }).last().waitFor({ timeout: 15000 });
  const rootText = await page.locator(".xterm-rows").innerText();
  if (!rootText.includes("0") || !rootText.includes("/root"))
    throw new Error(`root terminal identity missing: ${rootText}`);
  report.checks.push("separate Root dialog opened a real uid 0 xterm session");
  await page.screenshot({
    path: path.join(output, "terminal-root-desktop-live.png"),
    animations: "disabled",
  });
  await page.getByRole("button", { name: "断开连接" }).click();
  await page.getByText("终端会话尚未连接").waitFor();

  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "新建会话", exact: true }).first().click();
  await page.locator(".xterm-rows").waitFor();
  await page.locator(".xterm-helper-textarea").focus();
  await page.keyboard.type("echo MOBILE_PTY_OK");
  await page.keyboard.press("Enter");
  await page.locator(".xterm-rows").getByText("MOBILE_PTY_OK", { exact: false }).last().waitFor({ timeout: 15000 });
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  if (overflow > 1) throw new Error(`mobile horizontal overflow: ${overflow}px`);
  report.mobileOverflow = overflow;
  report.checks.push("mobile xterm accepted keyboard input with no page overflow");
  await page.screenshot({
    path: path.join(output, "terminal-mobile-live.png"),
    animations: "disabled",
    fullPage: true,
  });
  await page.getByRole("button", { name: "断开连接" }).click();
  if (report.browserErrors.length) {
    throw new Error(`browser errors: ${JSON.stringify(report.browserErrors)}`);
  }
  fs.writeFileSync(
    path.join(output, "terminal-browser-acceptance.json"),
    JSON.stringify(report, null, 2) + "\n",
  );
  console.log(JSON.stringify({ ok: true, checks: report.checks.length, overflow }));
} finally {
  await browser.close();
}
