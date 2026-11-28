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
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "终端", exact: true }).click();
  stage = "first PTY";
  const [firstResponse] = await Promise.all([
    page.waitForResponse(response => response.url().endsWith("/api/terminal/sessions") && response.request().method() === "POST" && response.ok()),
    page.getByRole("button", { name: "新增终端会话" }).click().then(async () => {
      const dialog = page.getByRole("dialog", { name: "授权受限终端" });
      await dialog.waitFor();
      await dialog.locator("input").first().fill(access.password);
      await dialog.getByRole("button", { name: "验证并连接" }).click();
    }),
  ]);
  const first = await firstResponse.json();
  await page.locator(".xterm-rows").waitFor();
  await page.locator(".xterm-helper-textarea").focus();
  await page.keyboard.type("printf 'FIRST_M51_SESSION\\n'");
  await page.keyboard.press("Enter");
  await page.locator(".xterm-rows").getByText("FIRST_M51_SESSION", { exact: false }).last().waitFor();
  stage = "second PTY";
  const [secondResponse] = await Promise.all([
    page.waitForResponse(response => response.url().endsWith("/api/terminal/sessions") && response.request().method() === "POST" && response.ok()),
    page.getByRole("button", { name: "新增终端会话" }).click(),
  ]);
  const second = await secondResponse.json();
  if (first.id === second.id) throw new Error("server reused session ID");
  await page.getByRole("button", { name: "切换会话 2 panel-task" }).waitFor();
  await page.locator(".xterm-helper-textarea").focus();
  await page.keyboard.type("printf 'SECOND_M51_SESSION\\n'");
  await page.keyboard.press("Enter");
  await page.locator(".xterm-rows").getByText("SECOND_M51_SESSION", { exact: false }).last().waitFor();
  stage = "terminal appearance settings";
  await page.getByRole("button", { name: "设置", exact: true }).click();
  const settings = page.getByRole("dialog", { name: "终端显示设置" });
  await settings.waitFor();
  stage = "terminal font input";
  await settings.locator("input[type=number]").fill("15");
  stage = "terminal cursor switch";
  await settings.locator(".el-switch").click();
  stage = "terminal settings save";
  await settings.getByRole("button", { name: "保存设置" }).click();
  const preference = await page.evaluate(() => JSON.parse(localStorage.getItem("panel-terminal-display") || "null"));
  if (preference?.fontSize !== 15 || preference?.cursorBlink !== false) throw new Error("terminal settings were not saved");
  const appliedFont = await page.evaluate(() => ({ root: getComputedStyle(document.querySelector(".xterm")).fontSize, measure: getComputedStyle(document.querySelector(".xterm-char-measure-element")).fontSize }));
  if (appliedFont.measure !== "15px") throw new Error(`xterm font size not applied: ${JSON.stringify(appliedFont)}`);
  stage = "switching";
  await page.getByRole("button", { name: "切换会话 1 panel-task" }).click();
  await page.locator(".xterm-rows").getByText("FIRST_M51_SESSION", { exact: false }).last().waitFor();
  const firstView = await page.locator(".xterm-rows").innerText();
  if (firstView.includes("SECOND_M51_SESSION")) throw new Error("second output leaked into first PTY");
  await page.getByRole("button", { name: "切换会话 2 panel-task" }).click();
  await page.locator(".xterm-rows").getByText("SECOND_M51_SESSION", { exact: false }).last().waitFor();
  await page.getByRole("button", { name: "设置", exact: true }).click();
  const restoredSize = await page.getByRole("dialog", { name: "终端显示设置" }).locator("input[type=number]").inputValue();
  if (restoredSize !== "15") throw new Error("terminal setting was lost after session switch");
  await page.getByRole("dialog", { name: "终端显示设置" }).getByRole("button", { name: "取消" }).click();
  await page.getByRole("dialog", { name: "终端显示设置" }).waitFor({ state: "hidden" });
  await page.locator(".el-message").first().waitFor({ state: "hidden" });
  const secondView = await page.locator(".xterm-rows").innerText();
  if (secondView.includes("FIRST_M51_SESSION")) throw new Error("first output leaked into second PTY");
  stage = "mixed Root authorization";
  await page.screenshot({ path: "docs/screenshots/terminal-x86/terminal-multisession.png", animations: "disabled" });
  const [rootResponse] = await Promise.all([
    page.waitForResponse(response => response.url().endsWith("/api/terminal/root/sessions") && response.request().method() === "POST" && response.ok()),
    page.getByRole("button", { name: "Root 会话", exact: true }).first().click().then(async () => {
      const dialog = page.getByRole("dialog", { name: "授权 Root 终端" });
      await dialog.waitFor();
      await dialog.locator("input").nth(0).fill(access.password);
      await dialog.locator("input").nth(2).fill("ROOT");
      await dialog.getByRole("button", { name: "验证并连接" }).click();
    }),
  ]);
  const root = await rootResponse.json();
  if (root.user !== "root") throw new Error("Root PTY did not use root account");
  await page.locator(".xterm-helper-textarea").focus();
  await page.keyboard.type("whoami");
  await page.keyboard.press("Enter");
  await page.locator(".xterm-rows").getByText("root", { exact: false }).last().waitFor();
  await page.getByRole("button", { name: "切换会话 2 panel-task" }).click();
  await page.locator(".xterm-rows").getByText("SECOND_M51_SESSION", { exact: false }).last().waitFor();
  if ((await page.locator(".xterm-rows").innerText()).includes("whoami")) throw new Error("Root output leaked into restricted PTY");
  stage = "mobile and close";
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`mobile overflow ${overflow}, browser errors ${errors.length}`);
  await page.getByRole("button", { name: "关闭终端标签 3" }).click();
  await page.getByRole("button", { name: "关闭终端标签 1" }).click();
  await page.getByRole("button", { name: "切换终端标签 1 panel-task" }).waitFor();
  await page.getByRole("button", { name: "断开连接" }).click();
  await page.getByText("终端会话尚未连接").waitFor();
  console.log(JSON.stringify({ ok: true, sessions: 3, mixedRoot: true, isolatedOutput: true, displaySettings: true, mobileOverflow: overflow, closed: true }));
} catch (error) {
  console.error(`terminal multisession failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  try {
    if (page) {
      await page.keyboard.press("Escape");
      await page.setViewportSize({ width: 1680, height: 945 });
      for (let attempt = 0; attempt < 4; attempt++) {
        const close = page.getByRole("button", { name: /^关闭终端标签 / }).first();
        if (!await close.count()) break;
        const before = await page.getByRole("button", { name: /^关闭终端标签 / }).count();
        await close.click({ timeout: 3000 });
        await page.waitForFunction(previous => document.querySelectorAll(".terminal-tab-close").length < previous, before, { timeout: 3000 });
      }
    }
  } catch { /* The x86 terminal service reaps any remaining test PTYs by idle timeout. */ }
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
