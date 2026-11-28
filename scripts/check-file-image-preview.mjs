#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const name = "__panel_preview_test__.png";
const png = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==", "base64");
const iconName = "__panel_preview_test__.ico";
const brokenName = "__panel_broken_preview_test__.png";
const oversizedName = "__panel_oversized_preview_test__.png";
const broken = Buffer.from("invalid image bytes");
const iconHeader = Buffer.alloc(22);
iconHeader.writeUInt16LE(1, 2); iconHeader.writeUInt16LE(1, 4);
iconHeader.writeUInt8(1, 6); iconHeader.writeUInt8(1, 7);
iconHeader.writeUInt16LE(1, 10); iconHeader.writeUInt16LE(32, 12);
iconHeader.writeUInt32LE(png.length, 14); iconHeader.writeUInt32LE(22, 18);
const ico = Buffer.concat([iconHeader, png]);
const typeCases = [["__panel_type_test__.php", "PHP 文件"], ["__panel_type_test__.md", "Markdown"], ["__panel_type_test__.conf", "配置文件"]];
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page;
let stage = "login";
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => {
    const url = new URL(route.request().url());
    if (/\/api\/sites\/[^/]+\/files\/download$/.test(url.pathname) && [name, iconName, brokenName].includes(url.searchParams.get("path"))) {
      const payload = url.searchParams.get("path") === name ? png : url.searchParams.get("path") === iconName ? ico : broken;
      await route.fulfill({ status: 200, body: payload, headers: { "content-type": "application/octet-stream", "content-length": String(payload.length) } });
    } else if (/\/api\/sites\/[^/]+\/files$/.test(url.pathname) && route.request().method() === "GET" && !url.searchParams.get("search")) {
      const response = await route.fetch({ headers: { ...route.request().headers(), origin } });
      const data = await response.json();
      data.entries = [...(data.entries || []), { name, path: name, kind: "file", size: png.length, mode: "0644", modified_at: new Date().toISOString() }];
      data.entries.push({ name: iconName, path: iconName, kind: "file", size: ico.length, mode: "0644", modified_at: new Date().toISOString() });
      data.entries.push({ name: brokenName, path: brokenName, kind: "file", size: broken.length, mode: "0644", modified_at: new Date().toISOString() });
      data.entries.push({ name: oversizedName, path: oversizedName, kind: "file", size: 8 * 1024 * 1024 + 1, mode: "0644", modified_at: new Date().toISOString() });
      for (const [fileName] of typeCases) data.entries.push({ name: fileName, path: fileName, kind: "file", size: 32, mode: "0644", modified_at: new Date().toISOString() });
      data.total = (data.total || 0) + 4 + typeCases.length;
      await route.fulfill({ status: response.status(), contentType: "application/json", body: JSON.stringify(data) });
    } else await route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) });
  });
  await page.goto(base);
  stage = "file page";
  await page.locator("nav").getByRole("button", { name: "文件", exact: true }).click();
  const row = page.locator(`.file-row[data-file="${name}"]`);
  await row.waitFor();
  if (!(await row.locator(".file-kind").innerText()).includes("图片文件")) throw new Error("PNG type label missing");
  if (!(await row.locator(".file-name .el-icon.image svg").count())) throw new Error("image icon missing");
  for (const [fileName, label] of typeCases) {
    if (!(await page.locator(`.file-row[data-file="${fileName}"] .file-kind`).innerText()).includes(label)) throw new Error(`${fileName} type label missing`);
  }
  await row.getByRole("button", { name: "预览", exact: true }).click();
  stage = "desktop image";
  const dialog = page.locator(".file-image-dialog");
  await dialog.getByRole("img", { name }).waitFor();
  await page.waitForFunction(() => document.querySelector(".file-image-dialog img")?.naturalWidth === 1);
  const blobURL = await dialog.locator("img").getAttribute("src");
  if (!blobURL?.startsWith("blob:")) throw new Error("image did not use a local object URL");
  await dialog.locator(".el-dialog__headerbtn").click();
  await dialog.waitFor({ state: "hidden" });
  const revoked = await page.evaluate(async url => { try { await fetch(url); return false; } catch { return true; } }, blobURL);
  if (!revoked) throw new Error("preview object URL was not revoked");
  stage = "icon image";
  await page.locator(`.file-row[data-file="${iconName}"]`).getByRole("button", { name: "预览", exact: true }).click();
  await page.waitForFunction(() => document.querySelector(".file-image-dialog img")?.naturalWidth === 1);
  await dialog.locator(".el-dialog__headerbtn").click();
  await dialog.waitFor({ state: "hidden" });
  stage = "broken image";
  await page.locator(`.file-row[data-file="${brokenName}"]`).getByRole("button", { name: "预览", exact: true }).click();
  await dialog.getByText("无法预览该图片，请下载检查文件格式。", { exact: true }).waitFor();
  await dialog.locator(".el-dialog__headerbtn").click();
  await dialog.waitFor({ state: "hidden" });
  if (await page.locator(`.file-row[data-file="${oversizedName}"]`).getByRole("button", { name: "预览", exact: true }).count()) throw new Error("oversized image offered preview");
  await page.setViewportSize({ width: 390, height: 844 });
  await row.getByRole("button", { name: "预览", exact: true }).click();
  stage = "mobile image";
  await page.waitForFunction(() => document.querySelector(".file-image-dialog img")?.naturalWidth === 1);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`overflow ${overflow}; browser errors ${errors.length}`);
  console.log(JSON.stringify({ ok: true, pngLoaded: true, icoLoaded: true, corruptImageExplained: true, oversizedImageBlocked: true, urlRevoked: true, maxPreviewMiB: 8, noServerMutation: true, mobileOverflow: overflow, browserErrors: 0 }));
} catch (error) {
  const imageState = page ? await page.locator(".file-image-dialog img").evaluateAll(images => images.map(image => ({ complete: image.complete, width: image.naturalWidth, height: image.naturalHeight }))).catch(() => []) : [];
  console.error(`file image preview failed at ${stage}: ${String(error).split("\n")[0]}; image ${JSON.stringify(imageState)}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
