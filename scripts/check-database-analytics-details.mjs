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
  const api = async path => {
    const response = await context.request.get(base + path, { headers: { Origin: origin } });
    if (!response.ok()) throw new Error(`${path} ${response.status()}`);
    return response.json();
  };
  const [metricData, redisData, jobData] = await Promise.all([api("/api/databases/metrics"), api("/api/redis/instances"), api("/api/databases/backup-jobs")]);
  const expectedRows = metricData.metrics.length + redisData.instances.filter(item => item.status === "running").length;
  const expectedBytes = metricData.metrics.reduce((sum, item) => sum + Math.max(0, item.bytes), 0) + redisData.instances.filter(item => item.status === "running").reduce((sum, item) => sum + Math.max(0, item.used_memory || 0), 0);
  const formatSize = bytes => {
    const units = ["B", "KiB", "MiB", "GiB"];
    let index = 0;
    while (bytes >= 1024 && index < units.length - 1) { bytes /= 1024; index++; }
    return bytes.toFixed(index ? 1 : 0) + " " + units[index];
  };
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  stage = "storage detail";
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "数据库", exact: true }).click();
  await page.getByRole("heading", { name: "数据库使用情况" }).waitFor();
  await page.waitForFunction(() => document.querySelector(".database-distribution-ring strong")?.textContent?.trim() !== "0 B");
  await page.getByRole("button", { name: "查看详情" }).click();
  const dialog = page.getByRole("dialog", { name: "数据库使用详情" });
  await dialog.waitFor();
  const rows = dialog.locator(".database-storage-row");
  await page.waitForFunction(count => document.querySelectorAll(".database-storage-row").length === count, expectedRows);
  if (await rows.count() !== expectedRows) throw new Error(`storage rows ${await rows.count()} != API ${expectedRows}`);
  const shownBytes = await dialog.locator(".database-storage-row").evaluateAll(nodes => nodes.map(node => node.querySelector("b")?.textContent?.trim()));
  if (expectedRows && shownBytes.some(value => !value)) throw new Error("storage row without real size");
  if (!(await dialog.innerText()).includes(`已统计用量 ${formatSize(expectedBytes)}`)) throw new Error("storage total disagrees with API");
  if (!(await dialog.innerText()).includes("不代表磁盘剩余空间")) throw new Error("estimate scope missing");
  await page.screenshot({ path: "docs/screenshots/reference-pages/database-storage-details.png", animations: "disabled" });
  await page.setViewportSize({ width: 390, height: 844 });
  const dialogOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (dialogOverflow > 1) throw new Error(`mobile storage dialog overflow ${dialogOverflow}`);
  await page.screenshot({ path: "docs/screenshots/reference-pages/database-storage-details-mobile.png", animations: "disabled" });
  await page.setViewportSize({ width: 1680, height: 945 });
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "hidden" });
  stage = "backup job details";
  await page.getByRole("button", { name: "查看更多" }).click();
  const backupDialog = page.getByRole("dialog", { name: "数据库备份任务" });
  await backupDialog.waitFor();
  const jobRows = await backupDialog.locator(".database-backup-job-list article").count();
  if (jobRows !== jobData.length) throw new Error(`backup task list ${jobRows} != API ${jobData.length}`);
  const sizedJobs = jobData.filter(job => job.state === "succeeded" && Number.isInteger(job.backup_bytes) && job.backup_bytes >= 0);
  for (const job of sizedJobs) {
    const row = backupDialog.locator(".database-backup-job-list article").nth(jobData.indexOf(job));
    if (!(await row.innerText()).includes(formatSize(job.backup_bytes))) throw new Error(`verified backup size missing for ${job.id}`);
  }
  if (jobRows) {
    await backupDialog.getByRole("button", { name: "查看任务" }).first().click();
    await page.getByText("任务详情", { exact: true }).waitFor();
    await page.getByText(jobData[0].id, { exact: true }).waitFor();
  }
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`mobile overflow ${overflow}, browser errors ${errors.length}`);
  console.log(JSON.stringify({ ok: true, storageRows: expectedRows, storageBytes: expectedBytes, jobRows, sizedJobs: sizedJobs.length, mobileOverflow: overflow }));
} catch (error) {
  console.error(`database analytics detail check failed at ${stage}: ${String(error).split("\n")[0]}`);
  if (page) await page.screenshot({ path: "docs/screenshots/reference-pages/database-analytics-check-failed.png", fullPage: true }).catch(() => {});
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
