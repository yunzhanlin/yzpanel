#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import { createHash, randomUUID } from "node:crypto";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const png = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==", "base64");
const name = `panel-preview-check-${randomUUID()}.png`;
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page, context, siteID = "", csrf = "", uploaded = false, cleaned = false;
try {
  context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  csrf = (await login.json()).csrf;
  const siteResponse = await context.request.get(base + "/api/sites", { headers: { Origin: origin } });
  if (!siteResponse.ok()) throw new Error(`sites ${siteResponse.status()}`);
  const sites = await siteResponse.json();
  siteID = sites.find(site => !["provisioning", "needs_attention"].includes(site.status))?.id || "";
  if (!siteID) throw new Error("no manageable site");
  const headers = { Origin: origin, "X-CSRF-Token": csrf, "X-File-SHA256": createHash("sha256").update(png).digest("hex"), "Content-Type": "application/octet-stream" };
  const upload = await context.request.post(`${base}/api/sites/${siteID}/files/upload?path=${encodeURIComponent(name)}`, { headers, data: png });
  if (upload.status() !== 201) throw new Error(`upload ${upload.status()}`);
  uploaded = true;
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "文件", exact: true }).click();
  await page.getByRole("combobox", { name: "文件管理站点" }).selectOption(siteID);
  const row = page.locator(`.file-row[data-file="${name}"]`);
  await row.waitFor();
  await row.getByRole("button", { name: "预览", exact: true }).click();
  await page.waitForFunction(() => document.querySelector(".file-image-dialog img")?.naturalWidth === 1);
  if (errors.length) throw new Error(`browser errors ${errors.length}`);
  await page.locator(".file-image-dialog .el-dialog__headerbtn").click();
  await page.locator(".file-image-dialog").waitFor({ state: "hidden" });
  console.log(JSON.stringify({ ok: true, actualUpload: true, actualDownloadPreview: true, browserErrors: 0 }));
} catch (error) {
  console.error(`live file image preview failed: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  if (uploaded && context && siteID && csrf) {
    try {
      const endpoint = `${base}/api/sites/${siteID}/files/action`;
      const headers = { Origin: origin, "X-CSRF-Token": csrf, "Idempotency-Key": randomUUID() };
      const trashed = await context.request.post(endpoint, { headers, data: { action: "trash", path: name } });
      if (!trashed.ok()) throw new Error(`trash ${trashed.status()}`);
      const revision = await trashed.json();
      const purged = await context.request.post(endpoint, { headers: { ...headers, "Idempotency-Key": randomUUID() }, data: { action: "purge", trash_id: revision.id } });
      if (!purged.ok()) throw new Error(`purge ${purged.status()}`);
      cleaned = true;
    } catch (error) {
      console.error(`preview fixture cleanup failed for ${name}: ${String(error).split("\n")[0]}`);
      process.exitCode = 1;
    }
  }
  if (cleaned) console.log(JSON.stringify({ cleaned: true, testFileRemoved: true }));
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
