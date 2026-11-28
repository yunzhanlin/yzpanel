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
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  const [response] = await Promise.all([
    page.waitForResponse(item => item.url().endsWith("/api/monitor/processes") && item.ok()),
    page.locator("nav").getByRole("button", { name: "监控", exact: true }).click(),
  ]);
  const data = await response.json();
  if (!data.processes?.length) throw new Error("real Linux process sample empty");
  stage = "row detail";
  const row = page.locator(".monitor-process-table tbody tr").first();
  await row.locator("button", { hasText: "查看" }).waitFor();
  const pid = Number(await row.locator("td").nth(2).innerText());
  const name = (await row.locator("td").nth(1).innerText()).trim();
  const sampled = data.processes.find(item => item.pid === pid && item.name === name);
  if (!sampled) throw new Error(`visible process ${pid} not in API response`);
  await row.getByRole("button", { name: "查看" }).click();
  const detail = page.getByRole("dialog", { name: `${name} · 进程详情` });
  await detail.waitFor();
  const detailText = await detail.innerText();
  if (!detailText.includes(String(pid)) || !detailText.includes(name) || !detailText.includes(sampled.memory.toLocaleString("zh-CN") + " B")) throw new Error("detail disagrees with Linux process sample");
  await page.screenshot({ path: "docs/screenshots/reference-pages/monitor-process-detail.png", animations: "disabled" });
  await detail.getByRole("button", { name: "关闭", exact: true }).last().click();
  stage = "more processes";
  await page.locator(".monitor-process-heading").getByRole("button", { name: "查看更多" }).click();
  const list = page.getByRole("dialog", { name: "进程列表 · 前 20 项" });
  await list.waitFor();
  const rows = await list.locator(".el-table__body tr").count();
  if (rows !== Math.min(data.processes.length, 20)) throw new Error(`expanded process count ${rows} disagrees with API ${data.processes.length}`);
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`mobile overflow ${overflow}, browser errors ${errors.length}`);
  await list.getByRole("button", { name: "关闭", exact: true }).last().click();
  console.log(JSON.stringify({ ok: true, pid, moreRows: rows, mobileOverflow: overflow }));
} catch (error) {
  console.error(`monitor process detail failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
