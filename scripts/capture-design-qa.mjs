import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const access = JSON.parse(
  fs.readFileSync(
    process.env.PANEL_QA_ACCESS ||
      "/Volumes/MacSSD/MacData/PanelDev/private/access.json",
    "utf8",
  ),
);
const output = path.resolve(
  process.env.PANEL_QA_OUTPUT || "docs/screenshots/design-qa",
);
const accessEntry = typeof access.entry === "string" && /^\/?[A-Za-z0-9]{8,10}$/.test(access.entry) ? `/${access.entry.replace(/^\//, "")}` : "";
const baseURL = process.env.PANEL_QA_BASE || (accessEntry ? `${process.env.PANEL_QA_HOST || "http://127.0.0.1:15173"}${accessEntry}` : access.url || "http://127.0.0.1:15173");
const previewURL = process.env.PANEL_QA_HTML_FILE || accessEntry ? `${baseURL.replace(/\/$/, "")}/` : baseURL;
const settleMs = Number(process.env.PANEL_QA_SETTLE_MS || 700);
fs.mkdirSync(output, { recursive: true });

async function waitForSettledPage(page) {
  await page.waitForTimeout(settleMs);
  await page.locator(".el-loading-mask:visible").waitFor({ state: "hidden", timeout: 60000 });
  await page.waitForTimeout(150);
}

const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const page = await browser.newPage({
    viewport: { width: 1672, height: 941 },
  });
  const browserErrors = [];
  if (process.env.PANEL_QA_HTML_FILE) {
    await page.route(previewURL, (route) =>
      route.fulfill({ path: path.resolve(process.env.PANEL_QA_HTML_FILE), contentType: "text/html" }),
    );
  }
  if (process.env.PANEL_QA_ASSET_DIR) {
    const assetDir = path.resolve(process.env.PANEL_QA_ASSET_DIR);
    await page.route("**/assets/**", async (route) => {
      const name = path.basename(new URL(route.request().url()).pathname);
      const asset = path.join(assetDir, name);
      if (!fs.existsSync(asset)) throw new Error(`missing verified release asset ${name}`);
      await route.fulfill({ path: asset });
    });
  }
  if (process.env.PANEL_QA_ORIGIN) {
    await page.route("**/api/**", async (route) => {
      try {
        const response = await route.fetch({
          headers: { ...route.request().headers(), origin: process.env.PANEL_QA_ORIGIN },
        });
        await route.fulfill({ response });
      } catch {
        browserErrors.push(`QA API proxy failed: ${new URL(route.request().url()).pathname}`);
        await route.abort();
      }
    });
  }
  page.on("pageerror", (error) => browserErrors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") browserErrors.push(message.text());
  });
  if (process.env.PANEL_QA_LOGIN_ORIGIN) {
    const login = await page.request.post(`${baseURL}/api/login`, {
      headers: { Origin: process.env.PANEL_QA_LOGIN_ORIGIN },
      data: { username: access.username, password: access.password },
    });
    if (!login.ok()) throw new Error(`QA login HTTP ${login.status()}`);
    await page.goto(previewURL);
  } else {
    await page.goto(previewURL);
    await page.getByLabel("用户名", { exact: true }).fill(access.username);
    await page.getByLabel("密码", { exact: true }).fill(access.password);
    await page.getByRole("button", { name: "进入工作台" }).click();
  }
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await waitForSettledPage(page);
  browserErrors.length = 0;
  const tokens = await page.evaluate(() => {
    const sidebar = getComputedStyle(document.querySelector(".sidebar"));
    const topbar = getComputedStyle(document.querySelector(".topbar"));
    const card = getComputedStyle(document.querySelector(".panel-card"));
    return {
      viewport: [innerWidth, innerHeight],
      sidebarWidth: sidebar.width,
      sidebarBackground: sidebar.backgroundImage || sidebar.backgroundColor,
      topbarHeight: topbar.height,
      pageBackground: getComputedStyle(document.body).backgroundColor,
      cardRadius: card.borderRadius,
      primary: getComputedStyle(document.documentElement)
        .getPropertyValue("--panel-primary")
        .trim(),
    };
  });
  if (tokens.sidebarWidth !== "206px" || tokens.topbarHeight !== "64px") {
    throw new Error(`design token mismatch: ${JSON.stringify(tokens)}`);
  }
  await page.screenshot({
    path: path.join(output, "overview-desktop.png"),
    animations: "disabled",
  });

  const pages = [
    ["网站", "sites-desktop.png", ".site-list-card"],
    ["数据库", "databases-desktop.png", ".database-manager"],
    ["文件", "files-desktop.png", ".file-manager"],
    ["监控", "monitor-desktop.png", ".monitor-page"],
    ["安全", "security-desktop.png", ".security-page"],
    ["软件商店", "software-desktop.png", ".runtime-grid"],
    ["计划任务", "schedules-desktop.png", ".schedule-page"],
    ["终端", "terminal-desktop.png", ".terminal-page"],
    ["面板设置", "settings-desktop.png", ".settings-page .access-page"],
  ];
  const desktopGeometry = {};
  for (const [label, filename, ready] of pages) {
    await page
      .locator("nav")
      .getByRole("button", { name: label, exact: true })
      .click();
    await page.locator(ready).first().waitFor({ timeout: 30000 });
    await waitForSettledPage(page);
    if (label === "面板设置") {
      await page.getByLabel("管理域名", { exact: true }).waitFor({ state: "visible" });
      const idleControl = page.getByLabel("会话空闲超时分钟", { exact: true });
      await idleControl.waitFor({ state: "visible" });
      if (!(await idleControl.isEnabled())) throw new Error("settings session idle control is disabled");
      if (await page.locator(".access-page .el-alert--error").count()) throw new Error("settings API failed to load");
    }
    const expectedRow = label === "网站" ? process.env.PANEL_QA_EXPECT_SITE : label === "计划任务" ? process.env.PANEL_QA_EXPECT_SCHEDULE : "";
    if (expectedRow) await page.getByText(expectedRow, { exact: true }).first().waitFor({ timeout: 60000 });
    await page.evaluate(() => scrollTo(0, 0));
    await page.screenshot({
      path: path.join(output, filename),
      animations: "disabled",
    });
    if (label === "网站" || label === "数据库") {
      const selector = label === "网站" ? ".site-list-card" : ".database-items-section";
      const height = await page.locator(selector).evaluate((element) => Math.round(element.getBoundingClientRect().height));
      const minimum = label === "网站" ? 384 : 395;
      desktopGeometry[label] = { listHeight: height, minimum };
      if (height < minimum) throw new Error(`${label} desktop list height ${height}px < ${minimum}px`);
    }
    if (label === "计划任务") {
      desktopGeometry[label] = await page.evaluate(() => {
        const box = (selector) => {
          const rect = document.querySelector(selector).getBoundingClientRect();
          return { top: Math.round(rect.top), bottom: Math.round(rect.bottom), height: Math.round(rect.height) };
        };
        return {
          list: box(".schedule-list"),
          history: box(".run-history"),
          historyHeading: box(".run-history .card-heading"),
          historyTable: box(".run-history .el-table"),
          statistics: box(".run-statistics"),
          statisticsHeading: box(".run-statistics .card-heading"),
          statisticsBody: box(".run-statistics-body"),
        };
      });
    }
  }

  await page
    .locator("nav")
    .getByRole("button", { name: "概览", exact: true })
    .click();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "展开导航" }).click();
  await page.locator(".sidebar.open").waitFor();
  await page.screenshot({
    path: path.join(output, "overview-mobile-menu.png"),
    animations: "disabled",
  });
  const mobileOverflowByPage = {};
  for (const [label, , ready] of pages) {
    await page
      .locator("nav")
      .getByRole("button", { name: label, exact: true })
      .click();
    await page.locator(ready).first().waitFor({ timeout: 30000 });
    await waitForSettledPage(page);
    if (label === "面板设置") {
      await page.getByLabel("管理域名", { exact: true }).waitFor({ state: "visible" });
      if (!(await page.getByLabel("会话空闲超时分钟", { exact: true }).isEnabled())) throw new Error("mobile settings session idle control is disabled");
    }
    const overflow = await page.evaluate(
      () =>
        document.documentElement.scrollWidth -
        document.documentElement.clientWidth,
    );
    mobileOverflowByPage[label] = overflow;
    if (overflow > 1)
      throw new Error(`${label} mobile horizontal overflow: ${overflow}px`);
    if (label === "安全" || label === "终端" || label === "面板设置") {
      await page.screenshot({
        path: path.join(output, `${label === "安全" ? "security" : label === "终端" ? "terminal" : "settings"}-mobile.png`),
        animations: "disabled",
        fullPage: true,
      });
    }
    await page.getByRole("button", { name: "展开导航" }).click();
    await page.locator(".sidebar.open").waitFor();
  }
  const overflow = Math.max(...Object.values(mobileOverflowByPage));
  if (browserErrors.length) {
    throw new Error(`browser errors: ${JSON.stringify(browserErrors)}`);
  }
  fs.writeFileSync(
    path.join(output, "design-qa.json"),
    JSON.stringify(
      { tokens, desktopGeometry, mobileOverflow: overflow, mobileOverflowByPage, browserErrors },
      null,
      2,
    ),
  );
  console.log(
    `Captured design QA screenshots in ${output}; mobile overflow ${overflow}px`,
  );
} finally {
  await browser.close();
}
