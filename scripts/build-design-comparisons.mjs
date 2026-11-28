#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(".");
const reference = path.join(root, "docs/reference/baota-style");
const implementation = path.join(root, "docs/screenshots/reference-pages");
const output = path.join(root, "docs/screenshots/design-comparison");
const version = process.argv[2] || "current";
fs.mkdirSync(output, { recursive: true });
const pages = [
  ["databases", "数据库"],
  ["panel-access", "面板设置"],
  ["terminal", "终端"],
  ["monitor", "监控"],
  ["schedules", "计划任务"],
  ["runtimes", "软件商店"],
  ["security", "安全"],
  ["files", "文件"],
  ["sites", "网站"],
];
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  for (const [key, label] of pages) {
    const html = `<!doctype html><meta charset="utf-8"><style>*{box-sizing:border-box}html,body{margin:0;width:3360px;height:985px;background:#fff;font:18px system-ui;color:#14233d}.labels{height:40px;display:grid;grid-template-columns:1fr 1fr;align-items:center;font-weight:700}.labels span{padding-left:16px}.shots{display:flex}.shots img{display:block;width:1680px;height:945px;object-fit:fill}</style><div class="labels"><span>REFERENCE · ${label}</span><span>IMPLEMENTATION · ${label} · ${version}</span></div><div class="shots"><img src="file://${path.join(reference, `${key}.png`)}"><img src="file://${path.join(implementation, `${key}.png`)}"></div>`;
    const file = path.join(output, `.${key}.html`);
    fs.writeFileSync(file, html);
    const page = await browser.newPage({ viewport: { width: 3360, height: 985 } });
    await page.goto(`file://${file}`);
    await page.screenshot({ path: path.join(output, `${key}.png`) });
    await page.close();
    fs.unlinkSync(file);
  }
  const cells = pages
    .map(
      ([key, label], index) =>
        `<figure><figcaption>${index + 1}. ${label}</figcaption><div><img src="file://${path.join(reference, `${key}.png`)}"><img src="file://${path.join(implementation, `${key}.png`)}"></div></figure>`,
    )
    .join("");
  const overview = `<!doctype html><meta charset="utf-8"><style>*{box-sizing:border-box}html,body{margin:0;width:1680px;height:1005px;background:#fff;font:14px system-ui;color:#10213a}main{display:grid;grid-template-columns:repeat(3,560px)}figure{margin:0;width:560px;height:335px;overflow:hidden}figcaption{height:20px;padding:2px 8px;font-weight:700}figure div{display:grid;grid-template-rows:1fr 1fr;height:315px}img{display:block;width:560px;height:157.5px;object-fit:fill}</style><main>${cells}</main>`;
  const overviewFile = path.join(output, ".overview.html");
  fs.writeFileSync(overviewFile, overview);
  const page = await browser.newPage({ viewport: { width: 1680, height: 1005 } });
  await page.goto(`file://${overviewFile}`);
  await page.screenshot({ path: path.join(output, "all-pages.png") });
  await page.close();
  fs.unlinkSync(overviewFile);
  console.log(JSON.stringify({ ok: true, comparisons: pages.length }));
} finally {
  await browser.close();
}
