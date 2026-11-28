#!/usr/bin/env node
// Compare an unchanged crop from each full-size screenshot at identical coordinates.
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const [reference, implementation, output, xArg, yArg, widthArg, heightArg] = process.argv.slice(2);
const [x, y, width, height] = [xArg, yArg, widthArg, heightArg].map(Number);
if (!reference || !implementation || !output ||
    ![x, y, width, height].every(Number.isInteger) ||
    x < 0 || y < 0 || width < 1 || height < 1 ||
    x + width > 1672 || y + height > 941) {
  throw new Error("usage: render-design-focus.mjs REFERENCE IMPLEMENTATION OUTPUT X Y WIDTH HEIGHT");
}
const ref = fs.readFileSync(reference).toString("base64");
const app = fs.readFileSync(implementation).toString("base64");
fs.mkdirSync(path.dirname(output), { recursive: true });
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const page = await browser.newPage({ viewport: { width: width * 2, height }, deviceScaleFactor: 1 });
  await page.setContent(`<html><head><style>*{box-sizing:border-box}html,body{margin:0;padding:0}.pair{display:flex}.crop{width:${width}px;height:${height}px;overflow:hidden;position:relative;flex:none}.crop img{position:absolute;left:-${x}px;top:-${y}px;width:1672px;height:941px;max-width:none}</style></head><body><div class="pair"><div class="crop"><img alt="reference" src="data:image/png;base64,${ref}"></div><div class="crop"><img alt="implementation" src="data:image/png;base64,${app}"></div></div></body></html>`);
  await page.screenshot({ path: output, animations: "disabled" });
  console.log(output);
} finally {
  await browser.close();
}
