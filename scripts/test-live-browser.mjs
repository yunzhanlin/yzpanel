#!/usr/bin/env node
import { chromium } from '../web/node_modules/playwright-core/index.mjs';
import fs from 'node:fs';
import path from 'node:path';

const base = process.env.PANEL_BASE || 'http://127.0.0.1:19110';
const origin = process.env.PANEL_ORIGIN || 'http://127.0.0.1:19100';
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE, 'utf8'));
const out = process.env.PANEL_SCREENSHOT_DIR || '.local/live-debian12-screenshots';
fs.mkdirSync(out, { recursive: true });
const targets = [
  ['网站', '网站管理', 'sites'], ['数据库', '数据库管理', 'databases'],
  ['文件', '文件管理', 'files'], ['安全', '安全中心', 'security'],
  ['软件商店', '软件商店', 'store'], ['计划任务', '计划任务', 'tasks'],
  ['监控', '系统监控', 'monitor'], ['终端', '在线终端', 'terminal'],
  ['面板设置', '面板设置', 'settings'],
];
const browser = await chromium.launch({ channel: 'chrome', headless: true });
const report = { base, pages: [], errors: [] };
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + '/api/login', { headers: { Origin: origin }, data: access });
  if (!login.ok()) throw new Error(`login HTTP ${login.status()}`);
  const page = await context.newPage();
  page.on('pageerror', error => report.errors.push(error.message));
  // The release asset hashes are checked against the live host separately.
  // Serving the identical local build avoids a slow SSH tunnel for multi-MB JS/CSS.
  await page.route('**/assets/**', async route => {
    const name = path.basename(new URL(route.request().url()).pathname);
    const file = path.join(import.meta.dirname, '..', 'web', 'dist', 'assets', name);
    if (!fs.existsSync(file)) throw new Error(`missing release asset ${name}`);
    await route.fulfill({ path: file });
  });
  await page.route('**/api/**', async route => {
    const response = await route.fetch({ headers: { ...route.request().headers(), origin } });
    await route.fulfill({ response });
  });
  await page.goto(base, { waitUntil: 'commit', timeout: 120000 });
  try {
    await page.getByRole('heading', { name: '服务器总览' }).waitFor();
  } catch (error) {
    report.errors.push(`initial page: ${page.url()} ${((await page.locator('body').innerText({ timeout: 5000 })) || '').slice(0, 600)}`);
    fs.writeFileSync(path.join(out, 'report.json'), JSON.stringify(report, null, 2));
    try { await page.screenshot({ path: path.join(out, 'initial-state.png'), timeout: 3000 }); } catch {}
    throw error;
  }
  for (const [nav, heading, slug] of targets) {
    await page.locator('nav').getByRole('button', { name: nav, exact: true }).click();
    await page.getByRole('heading', { name: heading, exact: true }).waitFor();
    if (slug === 'databases') await page.getByText('panel_acceptance', { exact: true }).first().waitFor({ timeout: 120000 });
    await page.screenshot({ path: path.join(out, `${slug}-desktop.png`), animations: 'disabled' });
    const desktopOverflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: path.join(out, `${slug}-mobile.png`), animations: 'disabled' });
    const mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    if (desktopOverflow > 1 || mobileOverflow > 1) throw new Error(`${slug} overflow ${desktopOverflow}/${mobileOverflow}`);
    report.pages.push({ slug, heading, desktopOverflow, mobileOverflow });
    await page.setViewportSize({ width: 1680, height: 945 });
  }
  if (report.errors.length) throw new Error(`browser errors: ${report.errors.join('; ')}`);
  fs.writeFileSync(path.join(out, 'report.json'), JSON.stringify(report, null, 2));
  await page.unrouteAll({ behavior: 'ignoreErrors' });
  console.log(`LIVE BROWSER PASSED: ${report.pages.length} pages`);
} finally { await browser.close(); }
