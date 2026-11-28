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
  const response = await context.request.get(base + "/api/overview", { headers: { Origin: origin } });
  if (!response.ok()) throw new Error(`overview ${response.status()}`);
  const actual = await response.json();
  const size = bytes => bytes >= 1073741824 ? (bytes / 1073741824).toFixed(1) + " GB" : (bytes / 1048576).toFixed(1) + " MB";
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  let failOverview = false;
  await page.route("**/api/**", async route => {
    if (failOverview && route.request().url().endsWith("/api/overview")) {
      await route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ error: "test outage" }) });
      return;
    }
    await route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) });
  });
  stage = "real disk detail";
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "文件", exact: true }).click();
  const card = page.locator(".file-storage-card");
  await page.waitForFunction(() => document.querySelector(".file-storage-card .file-storage-donut strong")?.textContent?.includes("%"));
  await card.getByRole("button", { name: "查看详情" }).click();
  const dialog = page.getByRole("dialog", { name: "存储使用详情" });
  await dialog.waitFor();
  await dialog.getByText(`总容量`).waitFor();
  const detail = await dialog.innerText();
  for (const expected of [size(actual.disk_total), size(actual.disk_used), size(actual.disk_available)]) {
    if (!detail.includes(expected)) throw new Error(`API disk value missing: ${expected}`);
  }
  await page.screenshot({ path: "docs/screenshots/reference-pages/file-storage-details.png", animations: "disabled" });

  stage = "overview outage";
  failOverview = true;
  await dialog.getByRole("button", { name: "刷新读数" }).click();
  await dialog.getByText("test outage").waitFor();
  if (!(await card.innerText()).includes("读数暂不可用") || !(await card.innerText()).includes("—")) throw new Error("outage displayed as zero capacity");

  stage = "recovery and mobile";
  failOverview = false;
  await dialog.getByRole("button", { name: "刷新读数" }).click();
  await dialog.getByText("总容量").waitFor();
  if (!(await card.innerText()).includes(size(actual.disk_total))) throw new Error("disk card did not recover");
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`mobile overflow ${overflow}, browser errors ${errors.length}`);
  await page.screenshot({ path: "docs/screenshots/reference-pages/file-storage-details-mobile.png", animations: "disabled" });
  console.log(JSON.stringify({ ok: true, total: actual.disk_total, used: actual.disk_used, available: actual.disk_available, outageMarkedUnknown: true, mobileOverflow: overflow }));
} catch (error) {
  console.error(`file storage detail check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
