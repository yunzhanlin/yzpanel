#!/usr/bin/env node
// Render two unchanged 1672x941 screenshots in one browser frame for visual QA.
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const [reference, implementation, output] = process.argv.slice(2);
if (!reference || !implementation || !output) throw new Error("usage: render-design-comparison.mjs REFERENCE IMPLEMENTATION OUTPUT");
const ref = fs.readFileSync(reference).toString("base64");
const app = fs.readFileSync(implementation).toString("base64");
fs.mkdirSync(path.dirname(output), { recursive: true });
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 3344, height: 941 }, deviceScaleFactor: 1 });
  await page.setContent(`<html><head><style>*{box-sizing:border-box}html,body{margin:0;padding:0;background:white}.pair{display:flex;width:3344px;height:941px}.pair img{display:block;width:1672px;height:941px;object-fit:contain}</style></head><body><div class="pair"><img alt="reference" src="data:image/png;base64,${ref}"><img alt="implementation" src="data:image/png;base64,${app}"></div></body></html>`);
  await page.screenshot({ path: output, animations: "disabled" });
  console.log(output);
} finally { await browser.close(); }
