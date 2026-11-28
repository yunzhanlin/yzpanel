#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page;
let stage = "login";
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  page = await context.newPage();
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "面板设置", exact: true }).click();
  await page.getByRole("button", { name: "切换浅色主题" }).waitFor();
  stage = "theme choices";
  await page.getByRole("button", { name: "切换深色主题" }).click();
  if (!(await page.locator("html").evaluate(node => node.classList.contains("dark")))) throw new Error("dark theme not applied");
  await page.reload();
  if (!(await page.locator("html").evaluate(node => node.classList.contains("dark")))) throw new Error("dark theme not persisted");
  await page.locator("nav").getByRole("button", { name: "面板设置", exact: true }).click();
  await page.getByRole("button", { name: "切换浅色主题" }).click();
  if (await page.locator("html").evaluate(node => node.classList.contains("dark"))) throw new Error("light theme not restored");
  stage = "settings layout";
  const save = await page.getByRole("button", { name: "保存并验证" }).boundingBox();
  const card = await page.locator(".access-config").boundingBox();
  if (!save || !card || save.x > card.x + 100) throw new Error("save button not aligned to reference left edge");
  stage = "sidebar style";
  const sidebarSelect = page.locator(".theme-option-line .el-select__wrapper").nth(0);
  await sidebarSelect.click();
  await page.getByRole("option", { name: "紧凑图标栏" }).click();
  if (!await page.locator(".app-shell.sidebar-compact").count()) throw new Error("compact sidebar not applied");
  const sidebarWidth = await page.locator(".sidebar").evaluate(node => Math.round(node.getBoundingClientRect().width));
  if (sidebarWidth !== 72) throw new Error(`compact sidebar width ${sidebarWidth}`);
  stage = "display density";
  const densitySelect = page.locator(".theme-option-line .el-select__wrapper").nth(1);
  await densitySelect.click();
  await page.getByRole("option", { name: "紧凑", exact: true }).click();
  if (!await page.locator(".app-shell.density-compact").count()) throw new Error("compact density not applied");
  await page.reload();
  await page.locator(".app-shell.sidebar-compact.density-compact").waitFor();
  await page.locator("nav").getByRole("button", { name: "面板设置", exact: true }).click();
  await page.locator(".theme-option-line .el-select__wrapper").nth(0).click();
  await page.getByRole("option", { name: "默认样式" }).click();
  await page.locator(".theme-option-line .el-select__wrapper").nth(1).click();
  await page.getByRole("option", { name: "舒适（推荐）" }).click();
  if (await page.locator(".app-shell.sidebar-compact, .app-shell.density-compact").count()) throw new Error("display preferences not restored");
  stage = "editable panel port";
  const port = page.getByRole("spinbutton", { name: "面板 HTTPS 端口" });
  await port.fill("19446");
  if (await port.inputValue() !== "19446") throw new Error("panel port cannot be edited");
  await page.reload();
  await page.locator("nav").getByRole("button", { name: "面板设置", exact: true }).click();
  await page.getByRole("spinbutton", { name: "面板 HTTPS 端口" }).waitFor();
  if (await page.getByRole("spinbutton", { name: "面板 HTTPS 端口" }).inputValue() !== "19443") throw new Error("unsaved port changed live setting");
  console.log(JSON.stringify({ ok: true, themeButtons: true, persistence: true, saveButtonLeft: true, sidebarWidth, density: true, portInput: true }));
} catch (error) {
  console.error(`settings theme check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
