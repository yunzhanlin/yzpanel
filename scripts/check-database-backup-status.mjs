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
  const response = await context.request.get(base + "/api/databases/backup-jobs", { headers: { Origin: origin } });
  if (!response.ok()) throw new Error(`backup jobs ${response.status()}`);
  const realJobs = await response.json();
  const realBackups = realJobs.filter(job => job.kind === "backup_database");
  if (realBackups.some(job => !job.database_name)) throw new Error("real backup task missing safe database name");
  if (realBackups.some(job => job.database_name && !/^[a-z][a-z0-9_]{0,31}$/.test(job.database_name))) throw new Error("invalid public backup database name");
  const now = new Date().toISOString();
  const fixtureJobs = [
    { id: "f".repeat(32), kind: "backup_database", state: "failed", database_name: "qa_failed_backup", site_name: "MySQL", error: "测试接口临时故障", created_at: now, updated_at: now, steps: [] },
    { id: "e".repeat(32), kind: "backup_database", state: "running", database_name: "qa_running_backup", site_name: "MySQL", error: "", created_at: now, updated_at: now, steps: [] },
  ];
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => {
    const upstream = await route.fetch({ headers: { ...route.request().headers(), origin } });
    if (route.request().url().endsWith("/api/databases/backup-jobs") && upstream.ok()) {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([...fixtureJobs, ...await upstream.json()].slice(0, 20)) });
      return;
    }
    if (route.request().url().endsWith("/api/jobs") && upstream.ok()) {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([...fixtureJobs, ...await upstream.json()].slice(0, 100)) });
      return;
    }
    await route.fulfill({ response: upstream });
  });
  stage = "backup status card";
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "数据库", exact: true }).click();
  const status = page.locator(".database-analytics-card").filter({ has: page.getByRole("heading", { name: "备份任务状态" }) });
  await status.getByText("qa_failed_backup").waitFor();
  if (!(await status.innerText()).includes("备份失败") || !(await status.innerText()).includes("执行中")) throw new Error("failed/running statuses not shown");
  if (!(await status.locator(".database-analytics-row").first().getAttribute("title"))?.includes("测试接口临时故障")) throw new Error("failure explanation missing");
  await page.screenshot({ path: "docs/screenshots/reference-pages/database-backup-status-test-fixture.png", animations: "disabled" });
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1) throw new Error(`mobile backup status overflow ${overflow}`);
  stage = "full backup task history";
  await page.setViewportSize({ width: 1680, height: 945 });
  await status.getByRole("button", { name: "查看更多" }).click();
  const backupDialog = page.getByRole("dialog", { name: "数据库备份任务" });
  await backupDialog.getByText("qa_failed_backup").waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  const dialogOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (dialogOverflow > 1) throw new Error(`mobile backup task dialog overflow ${dialogOverflow}`);
  await page.screenshot({ path: "docs/screenshots/reference-pages/database-backup-history-test-fixture-mobile.png", animations: "disabled" });
  await page.setViewportSize({ width: 1680, height: 945 });
  await backupDialog.locator(".database-backup-job-list article").first().getByRole("button", { name: "查看任务" }).click();
  await page.getByText("任务详情", { exact: true }).waitFor();
  await page.getByText(fixtureJobs[0].id, { exact: true }).waitFor();
  if (errors.length) throw new Error(errors.join("; "));
  console.log(JSON.stringify({ ok: true, realBackupJobsInAPI: realBackups.length, failedVisible: true, runningVisible: true, fullHistory: true, taskDetail: true, mobileOverflow: overflow }));
} catch (error) {
  console.error(`database backup status check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
