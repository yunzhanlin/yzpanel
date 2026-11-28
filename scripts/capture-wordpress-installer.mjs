#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const port = Number(process.env.WORDPRESS_LOCAL_PORT || 18480);
const output = path.resolve("docs/screenshots/wordpress-x86");
fs.mkdirSync(output, { recursive: true });
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: "domcontentloaded", timeout: 30000 });
  await page.getByText("WordPress", { exact: false }).first().waitFor();
  if ((await page.locator("body").innerText()).includes("Error establishing a database connection")) throw new Error("WordPress database not connected");
  await page.screenshot({ path: path.join(output, "wordpress-installer-live.png"), fullPage: true });
  console.log(JSON.stringify({ ok: true, path: path.join(output, "wordpress-installer-live.png") }));
} finally {
  await browser.close();
}
