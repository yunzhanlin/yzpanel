#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const lima = "/Volumes/MacSSD/MacData/PanelDev/tools/lima/bin/limactl";
const limaEnv = { ...process.env, LIMA_HOME: "/Volumes/MacSSD/MacData/PanelDev/lima" };
const browser = await chromium.launch({ channel: "chrome", headless: true });
let context, page, created, site, oldIDs = new Set(), stage = "login";
function vm(...args) {
  return execFileSync(lima, ["shell", "--workdir=/workspace", "panel-install-x86", "sudo", ...args], { env: limaEnv, encoding: "utf8", timeout: 20000 });
}
async function api(endpoint) {
  const response = await context.request.get(base + "/api" + endpoint, { headers: { Origin: origin } });
  if (!response.ok()) throw new Error(`${endpoint} HTTP ${response.status()}`);
  return response.json();
}
try {
  context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login HTTP ${login.status()}`);
  const sites = await api("/sites");
  site = sites.find(item => item.status === "running" && /^[a-f0-9]{32}$/.test(item.id));
  if (!site) throw new Error("no suitable running site");
  oldIDs = new Set((await api("/backups")).backups.map(item => item.id));
  stage = "browser site-row backup action";
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "网站", exact: true }).click();
  await page.getByRole("textbox", { name: "搜索网站" }).fill(site.domain);
  const row = page.locator(".site-table tbody tr").filter({ hasText: site.domain });
  await row.getByRole("button", { name: "备份", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "创建网站文件备份" });
  await dialog.waitFor();
  if (!await dialog.getByText(site.name, { exact: false }).count()) throw new Error("site row did not preselect backup target");
  await dialog.getByRole("textbox", { name: "备份确认名称" }).fill(site.name);
  await dialog.getByRole("button", { name: "创建备份" }).click();
  stage = "real asynchronous archive result";
  let backup;
  for (let attempt = 0; attempt < 30; attempt++) {
    const rows = (await api("/backups")).backups;
    backup = rows.find(item => item.kind === "site" && item.target_id === site.id && !oldIDs.has(item.id));
    if (backup) break;
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  if (!backup) throw new Error("site backup job did not produce registered archive");
  created = backup;
  const downloaded = await context.request.get(base + `/api/backups/sites/${backup.id}/download`, { headers: { Origin: origin } });
  if (!downloaded.ok()) throw new Error(`archive download HTTP ${downloaded.status()}`);
  const bytes = await downloaded.body();
  if (bytes.subarray(0, 2).toString() !== "PK" || bytes.length !== backup.bytes || createHash("sha256").update(bytes).digest("hex") !== backup.sha256) throw new Error("downloaded ZIP differs from recorded size or SHA-256");
  const jobs = await api("/jobs");
  if (!jobs.some(item => item.kind === "backup_site" && item.site_id === site.id && item.state === "succeeded")) throw new Error("manual site backup job not completed");
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`mobile overflow ${overflow}, browser errors ${errors.length}`);
  console.log(JSON.stringify({ ok: true, realArchive: true, browserAction: true, sha256Verified: true, mobileOverflow: overflow }));
} catch (error) {
  console.error(`manual site backup x86 check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  try {
    if (!created && context && site) created = (await api("/backups")).backups.find(item => item.kind === "site" && item.target_id === site.id && !oldIDs.has(item.id));
    if (created && /^[a-f0-9]{32}$/.test(created.id) && /^[a-f0-9]{32}$/.test(created.target_id) && /^[a-f0-9]{64}$/.test(created.sha256) && Number.isSafeInteger(created.bytes)) {
      const endpoint = `http://executor/v1/sites/${created.target_id}/backups/${created.id}?bytes=${created.bytes}&sha256=${created.sha256}`;
      vm("curl", "-fsS", "--unix-socket", "/run/panel-executor/control.sock", "-X", "DELETE", endpoint);
      vm("sqlite3", "/var/lib/panel/panel.db", `DELETE FROM site_backups WHERE id='${created.id}' AND site_id='${created.target_id}' AND NOT EXISTS (SELECT 1 FROM schedule_artifacts WHERE artifact_id='${created.id}');`);
      if ((await api("/backups")).backups.some(item => item.id === created.id)) throw new Error("test backup metadata cleanup incomplete");
    }
  } catch (error) { console.error(`test backup cleanup failed: ${String(error).split("\n")[0]}`); process.exitCode = 1; }
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
