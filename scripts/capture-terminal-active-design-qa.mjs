#!/usr/bin/env node
// Capture a real, read-only restricted PTY at the nine-image desktop viewport.
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const access = JSON.parse(fs.readFileSync(process.env.PANEL_QA_ACCESS, "utf8"));
const base = process.env.PANEL_QA_BASE;
const origin = process.env.PANEL_QA_ORIGIN;
const output = path.resolve(process.env.PANEL_QA_OUTPUT || ".local/terminal-active-design-qa");
if (!base || !origin || !access.username || !access.password) throw new Error("PANEL_QA_ACCESS, PANEL_QA_BASE and PANEL_QA_ORIGIN are required");
fs.mkdirSync(output, { recursive: true });
const browser = await chromium.launch({ channel: "chrome", headless: true });
const errors = [];
let connected = false;
try {
  const page = await browser.newPage({ viewport: { width: 1672, height: 941 }, deviceScaleFactor: 1 });
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => { if (message.type() === "error") errors.push(message.text()); });
  const login = await page.request.post(`${base}/api/login`, {
    headers: { Origin: origin },
    data: { username: access.username, password: access.password },
  });
  if (!login.ok()) throw new Error(`login HTTP ${login.status()}`);
  await page.route("**/api/**", async (route) => {
    const response = await route.fetch({ headers: { ...route.request().headers(), origin } });
    await route.fulfill({ response });
  });
  await page.goto(base);
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "终端", exact: true }).click();
  await page.locator(".terminal-page").waitFor();
  await page.getByRole("button", { name: "新增终端会话" }).click();
  const dialog = page.getByRole("dialog", { name: "授权受限终端" });
  await dialog.waitFor();
  await dialog.locator("input").first().fill(access.password);
  await dialog.getByRole("button", { name: "验证并连接" }).click();
  await page.locator(".xterm-helper-textarea").waitFor();
  connected = true;
  await page.locator(".xterm-helper-textarea").focus();
  await page.keyboard.type("pwd; ls -la; id; df -h; free -m");
  await page.keyboard.press("Enter");
  await page.locator(".xterm-rows").getByText("panel-task", { exact: false }).first().waitFor({ timeout: 20000 });
  await page.locator(".xterm-rows").getByText("Swap:", { exact: false }).last().waitFor({ timeout: 20000 });
  await page.screenshot({ path: path.join(output, "terminal-active-desktop.png"), animations: "disabled" });
  if (errors.length) throw new Error(`browser errors: ${JSON.stringify(errors)}`);
  fs.writeFileSync(path.join(output, "result.json"), JSON.stringify({ ok: true, viewport: [1672, 941], deviceScaleFactor: 1, browserErrors: errors }, null, 2) + "\n");
  console.log("real restricted terminal captured without browser errors");
} finally {
  if (connected) {
    const pages = browser.contexts().flatMap((context) => context.pages());
    for (const page of pages) {
      try { await page.getByRole("button", { name: "断开连接" }).click({ timeout: 3000 }); } catch {}
    }
  }
  await browser.close();
}
