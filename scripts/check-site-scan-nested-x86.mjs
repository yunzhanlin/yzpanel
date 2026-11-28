#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const dev = "/Volumes/MacSSD/MacData/PanelDev";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || path.join(dev, "private/x86-access.json"), "utf8"));
const lima = path.join(dev, "tools/lima/bin/limactl");
const limaEnv = { ...process.env, LIMA_HOME: path.join(dev, "lima") };
const browser = await chromium.launch({ channel: "chrome", headless: true });
const fixture = `panel-scan-${Date.now().toString(16)}`;
let context, page, fixturePath, csrf = "", stage = "login";
function vm(...args) { return execFileSync(lima, ["shell", "--workdir=/workspace", "panel-install-x86", "sudo", ...args], { env: limaEnv, encoding: "utf8", timeout: 12000 }); }
async function scan() {
  const response = await context.request.post(base + "/api/security/site-scan", { headers: { Origin: origin, "X-CSRF-Token": csrf }, data: {} });
  if (!response.ok()) throw new Error(`site scan HTTP ${response.status()}`);
  return response.json();
}
try {
  context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login HTTP ${login.status()}`);
  csrf = (await login.json()).csrf;
  const response = await context.request.get(base + "/api/sites", { headers: { Origin: origin } });
  const sites = await response.json();
  const site = sites.slice(0, 3).find(item => item.status === "running" && /^[a-f0-9-]{20,60}$/.test(item.id));
  if (!site) throw new Error("no eligible managed site for bounded scan fixture");
  fixturePath = `/srv/panel/sites/${site.id}/public/${fixture}`;
  stage = "create temporary nested clues";
  vm("mkdir", "-p", fixturePath + "/nested");
  vm("touch", fixturePath + "/nested/.env", fixturePath + "/server.key");
  vm("ln", "-s", "/etc", fixturePath + "/linked-system");
  stage = "real nested scan";
  const report = await scan();
  const found = report.sites.find(item => item.site_id === site.id);
  const paths = new Set(found?.findings.map(item => item.path) || []);
  if (!paths.has(`${fixture}/nested/.env`) || !paths.has(`${fixture}/server.key`) || [...paths].some(item => item.startsWith(`${fixture}/linked-system/`))) throw new Error("nested scan findings or symlink boundary invalid");
  stage = "browser security detail";
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "安全", exact: true }).click();
  const row = page.locator(".compact-table tr").filter({ hasText: site.domain }).first();
  await row.getByRole("button", { name: "查看" }).click();
  await page.getByText(`${fixture}/nested/.env`, { exact: true }).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (errors.length || overflow > 1) throw new Error(`browser errors ${errors.length}, mobile overflow ${overflow}`);
  console.log(JSON.stringify({ ok: true, nestedClues: 2, symlinkBoundary: true, browserDetail: true, mobileOverflow: overflow }));
} catch (error) {
  console.error(`nested site scan x86 check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  try { if (fixturePath) { vm("rm", "-rf", fixturePath); await scan(); } }
  catch (error) { console.error(`scan fixture cleanup failed: ${String(error).split("\n")[0]}`); process.exitCode = 1; }
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
