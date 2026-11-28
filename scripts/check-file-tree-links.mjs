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
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "文件", exact: true }).click();
  await page.getByRole("heading", { name: "文件管理", exact: true }).first().waitFor();
  for (const name of ["bin", "lib", "lib64", "sbin"]) {
    const row = page.locator(".file-system-tree .file-tree-node").filter({ has: page.locator(".file-tree-directory span").getByText(name, { exact: true }) }).first();
    await row.waitFor();
    const button = row.locator(".file-tree-directory");
    if (!(await button.isDisabled()) || !(await button.getAttribute("title"))?.includes("不能进入")) throw new Error(`${name} symlink incorrectly navigable`);
    if (!(await row.locator(".file-tree-link-marker").count())) throw new Error(`${name} lacks symlink marker`);
  }
  const rootNames = await page.locator(".file-system-tree .file-tree-node").evaluateAll(rows => rows.filter(row => row.style.paddingLeft === "8px").map(row => row.querySelector(".file-tree-directory span")?.textContent));
  for (const [before, after] of [["bin", "boot"], ["lib", "media"], ["sbin", "srv"]]) {
    if (rootNames.indexOf(before) < 0 || rootNames.indexOf(after) < 0 || rootNames.indexOf(before) >= rootNames.indexOf(after)) throw new Error(`root order ${before}/${after}`);
  }
  const denied = await context.request.get(base + "/api/filesystem?path=%2Fbin&limit=10", { headers: { Origin: origin } });
  if (denied.ok()) throw new Error("backend allowed traversal through /bin symlink");
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`overflow ${overflow}; browser errors ${errors.length}`);
  console.log(JSON.stringify({ ok: true, visibleRootLinks: 4, orderedWithDirectories: true, nonNavigable: true, backendTraversalDenied: true, mobileOverflow: overflow, browserErrors: 0 }));
} catch (error) {
  console.error(`file tree links failed: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
