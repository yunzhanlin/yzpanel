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
  const history = await context.request.get(base + "/api/monitor/history?range=1h", { headers: { Origin: origin } });
  if (!history.ok() || (await history.json()).points.length < 2) throw new Error("real history unavailable");
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "监控", exact: true }).click();
  stage = "real TCP connections";
  const [connectionResponse] = await Promise.all([
    page.waitForResponse(response => response.url().endsWith("/api/monitor/processes") && response.ok()),
    page.getByRole("button", { name: "刷新", exact: true }).click(),
  ]);
  const connectionData = await connectionResponse.json();
  if (!Number.isInteger(connectionData.tcp_connections) || connectionData.tcp_connections < 0) throw new Error("Linux TCP count unavailable");
  await page.waitForFunction(count => {
    const card = [...document.querySelectorAll(".monitor-summary article")].find(item => item.textContent?.includes("在线连接数"));
    return card?.querySelector("strong")?.textContent?.trim() === String(count);
  }, connectionData.tcp_connections);
  stage = "range controls";
  if (!await page.locator(".monitor-auto-refresh").innerText().then(text => text.includes("30 秒"))) throw new Error("refresh label missing");
  await Promise.all([
    page.waitForResponse(response => response.url().includes("/monitor/history?range=24h") && response.ok()),
    page.getByRole("group", { name: "历史范围" }).getByRole("button", { name: "24小时" }).click(),
  ]);
  if (await page.getByRole("group", { name: "历史范围" }).getByRole("button", { name: "24小时" }).getAttribute("aria-pressed") !== "true") throw new Error("24h selection missing");
  await page.getByRole("button", { name: "更多历史范围" }).click();
  await Promise.all([
    page.waitForResponse(response => response.url().includes("/monitor/history?range=6h") && response.ok()),
    page.getByRole("menuitem", { name: "6小时" }).click(),
  ]);
  await Promise.all([
    page.waitForResponse(response => response.url().includes("/monitor/history?range=1h") && response.ok()),
    page.getByRole("group", { name: "历史范围" }).getByRole("button", { name: "1小时" }).click(),
  ]);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => ![...document.querySelectorAll(".el-dropdown__popper")].some(el => el.getBoundingClientRect().width > 0 && getComputedStyle(el).visibility !== "hidden"));
  stage = "chart axes and hover";
  const chart = page.locator(".cpu-chart-card svg[aria-label='CPU 使用率历史折线']");
  await chart.waitFor();
  if (await page.locator(".cpu-chart-card .chart-axis span").count() !== 6) throw new Error("time ticks missing");
  if (!await page.locator(".cpu-chart-card path[fill='url(#monitor-cpu-fill)']").count()) throw new Error("real-sample area missing");
  const box = await chart.boundingBox();
  await page.mouse.move(box.x + box.width * .5, box.y + box.height * .5);
  await page.locator(".cpu-chart-card .monitor-chart-tooltip").waitFor();
  if (await page.locator(".memory-chart-card .monitor-chart-tooltip").count()) throw new Error("tooltip shown on inactive chart");
  const tooltip = await page.locator(".cpu-chart-card .monitor-chart-tooltip").innerText();
  if (!tooltip.includes("CPU：") || tooltip.includes("NaN")) throw new Error("invalid live tooltip");
  const network = page.locator(".network-chart-card svg[aria-label='网络接收和发送速率历史折线']");
  const networkBox = await network.boundingBox();
  await page.mouse.move(networkBox.x + networkBox.width * .4, networkBox.y + networkBox.height * .5);
  await page.locator(".network-chart-card .monitor-chart-tooltip").waitFor();
  if (await page.locator(".cpu-chart-card .monitor-chart-tooltip").count()) throw new Error("previous tooltip persisted");
  stage = "responsive";
  await page.setViewportSize({ width: 390, height: 844 });
  await page.mouse.move(0, 0);
  if (!await page.getByRole("group", { name: "历史范围" }).isVisible()) throw new Error("mobile range controls hidden");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1) {
    const wide = await page.evaluate(() => [...document.querySelectorAll("body *")].map(el => ({ tag: el.tagName, className: typeof el.className === "string" ? el.className.slice(0, 100) : "", left: Math.round(el.getBoundingClientRect().left), right: Math.round(el.getBoundingClientRect().right) })).filter(el => el.right > innerWidth + 2).sort((a, b) => b.right - a.right).slice(0, 8));
    console.error(JSON.stringify({ wide }));
  }
  if (overflow > 1 || errors.length) throw new Error(`mobile overflow ${overflow}, errors ${errors.length}`);
  console.log(JSON.stringify({ ok: true, realSamples: true, tcpConnections: connectionData.tcp_connections, rangeControls: true, ticks: 6, tooltip: true, mobileOverflow: overflow }));
} catch (error) {
  console.error(`monitor reference check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
