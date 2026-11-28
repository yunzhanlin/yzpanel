#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page;
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error("login failed");
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "文件", exact: true }).click();
  if (!(await page.locator(".page-heading p").innerText()).includes("上传、下载、编辑、压缩解压")) throw new Error("file heading subtitle differs from reference");
  if (await page.locator(".page-heading").getByRole("button", { name: "刷新", exact: true }).count()) throw new Error("duplicate heading refresh action");
  await page.locator(".file-toolbar .el-button").filter({ hasText: "上传文件" }).first().waitFor();
  await page.locator(".file-readonly-label").waitFor({ state: "hidden" });
  await page.locator(".file-tree-root").click();
  await page.locator(".file-readonly-label").waitFor();
  await page.locator(".file-tree-directory").filter({ hasText: "etc" }).first().click();
  const pathInput = page.getByRole("textbox", { name: "文件路径" });
  if (await pathInput.inputValue() !== "/etc") throw new Error("server path input did not follow directory navigation");
  if (await page.locator(".file-tree-directory").count() < 10) throw new Error("system directory tree missing");
  const symlink = await context.request.get(base + "/api/filesystem?path=%2Fbin", { headers: { Origin: origin } });
  if (symlink.status() !== 409) throw new Error(`symlink traversal status ${symlink.status()}`);
  const picker = page.getByRole("combobox", { name: "文件管理站点" });
  const firstSite = await picker.locator("option:not([value=''])").first().getAttribute("value");
  if (!firstSite) throw new Error("managed site missing");
  const managedPath = `/srv/panel/sites/${firstSite}/public`;
  const jumped = page.waitForResponse(response => response.url().includes(`/api/sites/${firstSite}/files?`) && response.ok());
  await pathInput.fill(managedPath);
  await pathInput.press("Enter");
  await jumped;
  await page.locator(".file-readonly-label").waitFor({ state: "hidden" });
  await page.getByRole("button", { name: "后退目录" }).click();
  await page.locator(".file-readonly-label").waitFor();
  if (await pathInput.inputValue() !== "/etc") throw new Error("file history did not restore previous server directory");
  await page.getByRole("button", { name: "前进目录" }).click();
  await page.locator(".file-readonly-label").waitFor({ state: "hidden" });
  await page.getByRole("button", { name: "上级目录" }).click();
  await page.locator(".file-readonly-label").waitFor();
  if (await pathInput.inputValue() !== `/srv/panel/sites/${firstSite}`) throw new Error("file parent directory navigation invalid");
  for (const folder of ["/srv", "/srv/panel", "/srv/panel/sites", `/srv/panel/sites/${firstSite}`]) {
    await page.getByRole("button", { name: `展开 ${folder}` }).click();
  }
  const navigated = page.waitForResponse(response => response.url().includes(`/api/sites/${firstSite}/files?`) && response.ok());
  await page.locator(".file-tree-node").filter({ has: page.getByRole("button", { name: `展开 ${managedPath}` }) }).locator(".file-tree-directory").click();
  await navigated;
  if (await picker.inputValue() !== firstSite) throw new Error("system tree did not enter managed site context");
  await page.locator(".file-readonly-label").waitFor({ state: "hidden" });
  const siteLoaded = page.waitForResponse(response => response.url().includes(`/api/sites/${firstSite}/files?`) && response.ok());
  await page.locator(".file-tree-site").first().click();
  await siteLoaded;
  const firstEntry = page.locator(".file-row[data-file]").first();
  await firstEntry.waitFor();
  const inspectedName = await firstEntry.getAttribute("data-file");
  await firstEntry.locator(".file-size").click();
  if (await page.locator(".file-info-card .file-info-folder strong").textContent() !== inspectedName) throw new Error("selected file did not update info card");
  if (!await page.locator(".file-info-card dl").textContent().then(value => value.includes(inspectedName))) throw new Error("selected file path missing from info card");
  await page.locator(".file-toolbar .el-button").filter({ hasText: "上传文件" }).first().waitFor();
  await page.locator(".file-readonly-label").waitFor({ state: "hidden" });
  await page.locator("nav").getByRole("button", { name: "网站", exact: true }).click();
  await page.locator("nav").getByRole("button", { name: "文件", exact: true }).click();
  await page.locator(".file-readonly-label").waitFor({ state: "hidden" });
  await page.setViewportSize({ width: 390, height: 844 });
  const mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (mobileOverflow > 1) throw new Error(`file page mobile overflow ${mobileOverflow}`);
  if (errors.length) throw new Error(errors.join("; "));
  console.log(JSON.stringify({ ok: true, rootTree: true, symlinkBlocked: true, managedSiteMode: true, unifiedTreeNavigation: true, selectedFileInfo: true, mobileOverflow }));
} catch (error) {
  console.error("file page check failed: " + String(error).split("\n")[0]);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
