import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
const root = process.env.PANEL_DEV_HOME || "/Volumes/MacSSD/MacData/PanelDev";
const access = JSON.parse(
  fs.readFileSync(path.join(root, "private/access.json"), "utf8"),
);
const shots = path.resolve("../docs/screenshots");
test("真实 Linux 建站、配置、启停与移动端登录", async ({ page, context }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "登录工作台" })).toBeVisible();
  await page.screenshot({
    path: path.join(shots, "login-desktop.png"),
    fullPage: true,
    animations: "disabled",
  });
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  await expect(page.locator(".server-status")).toContainText("服务器在线");
  const slug = "demo-" + Date.now();
  await page.getByRole("button", { name: "创建网站", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("网站名称").fill("第一个开发站点");
  await dialog.getByLabel("站点标识").fill(slug);
  await dialog.getByRole("button", { name: "创建网站", exact: true }).click();
  await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
    timeout: 40000,
  });
  await expect(page.locator(".el-timeline")).toContainText("HTTP 200");
  await page.screenshot({
    path: path.join(shots, "job-verified.png"),
    fullPage: true,
    animations: "disabled",
  });
  await page.keyboard.press("Escape");
  const site = await context.newPage();
  await site.goto(`http://${slug}.localhost:19101/`);
  await expect(
    site.getByRole("heading", { name: "第一个开发站点" }),
  ).toBeVisible();
  await site.screenshot({
    path: path.join(shots, "actual-nginx-site.png"),
    fullPage: true,
    animations: "disabled",
  });
  await site.close();
  await page
    .locator("nav")
    .getByRole("button", { name: "网站", exact: true })
    .click();
  const row = page.locator(".el-table__row").filter({ hasText: slug });
  await expect(row).toContainText("运行中");
  await row.getByRole("button", { name: "查看配置" }).click();
  await expect(page.locator(".code-block")).toContainText(
    `server_name ${slug}.localhost`,
  );
  await page.keyboard.press("Escape");
  await row.getByRole("button", { name: "停用", exact: true }).click();
  await page
    .locator(".el-message-box")
    .getByRole("button", { name: "停用", exact: true })
    .click();
  await expect(row).toContainText("已停用", { timeout: 30000 });
  const stopped = await page.request.get("http://127.0.0.1:19101/", {
    headers: { Host: slug + ".localhost" },
  });
  expect(stopped.status()).toBe(404);
  await row.getByRole("button", { name: "启用", exact: true }).click();
  await expect(row).toContainText("运行中", { timeout: 30000 });
  await page.screenshot({
    path: path.join(shots, "sites-desktop.png"),
    fullPage: true,
    animations: "disabled",
  });
  await page
    .locator("nav")
    .getByRole("button", { name: "运行环境", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "软件版本目录" }),
  ).toBeVisible();
  await page
    .locator(".runtime-card")
    .filter({ has: page.getByRole("heading", { name: "PHP", exact: true }) })
    .locator(".el-select__wrapper")
    .click();
  await page
    .getByRole("option", { name: "8.3.33 · 安全维护", exact: true })
    .click();
  await page.screenshot({
    path: path.join(shots, "runtime-catalog.png"),
    fullPage: true,
    animations: "disabled",
  });
  await page
    .locator("nav")
    .getByRole("button", { name: "总览", exact: true })
    .click();
  await expect(page.locator("svg polyline")).toHaveCount(2);
  await page.screenshot({
    path: path.join(shots, "overview-desktop.png"),
    fullPage: true,
    animations: "disabled",
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForFunction(
    () =>
      document.querySelector(".sidebar")!.getBoundingClientRect().right <= 0,
  );
  await page.screenshot({
    path: path.join(shots, "overview-mobile.png"),
    fullPage: true,
    animations: "disabled",
  });
  const width = await page.evaluate(() => ({
    scroll: document.documentElement.scrollWidth,
    viewport: innerWidth,
  }));
  expect(width.scroll).toBeLessThanOrEqual(width.viewport);
  await page.getByRole("button", { name: "展开导航" }).click();
  await page.locator(".account").click();
  await expect(page.getByRole("heading", { name: "登录工作台" })).toBeVisible();
  await page.screenshot({
    path: path.join(shots, "login-mobile.png"),
    fullPage: true,
    animations: "disabled",
  });
  const unauth = await page.request.get("/api/sites");
  expect(unauth.status()).toBe(401);
  expect(errors).toEqual([]);
  fs.writeFileSync(
    path.resolve("../.local/e2e-site.json"),
    JSON.stringify(
      {
        slug,
        domain: slug + ".localhost",
        verified: [
          "HTTP 200",
          "disable HTTP 404",
          "enable HTTP 200",
          "config",
          "logout",
          "mobile",
        ],
      },
      null,
      2,
    ),
  );
});

test("通过界面创建 PHP 网站并切换独立版本", async ({ page, context }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("/");
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  const slug = "php-browser-" + Date.now();
  await page.getByRole("button", { name: "创建网站", exact: true }).click();
  let dialog = page.getByRole("dialog");
  await dialog.getByLabel("网站名称").fill("浏览器 PHP 验收");
  await dialog.getByLabel("站点标识").fill(slug);
  await dialog.locator(".el-select__wrapper").click();
  await page.getByRole("option", { name: "PHP 8.2.33", exact: true }).click();
  await dialog.getByRole("button", { name: "创建网站", exact: true }).click();
  await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
    timeout: 40000,
  });
  await expect(page.locator(".el-timeline")).toContainText("候选 FPM Socket");
  await page.keyboard.press("Escape");
  const site = await context.newPage();
  await site.goto(`http://${slug}.localhost:19101`);
  await expect(site.locator("[data-php-runtime]")).toHaveAttribute(
    "data-php-runtime",
    "8.2.33",
  );
  await page
    .locator("nav")
    .getByRole("button", { name: "网站", exact: true })
    .click();
  const row = page.locator(".el-table__row").filter({ hasText: slug });
  await expect(row).toContainText("PHP 8.2.33");
  await row.getByRole("button", { name: "PHP 版本", exact: true }).click();
  dialog = page.getByRole("dialog");
  await dialog.locator(".el-select__wrapper").click();
  await page.getByRole("option", { name: "PHP 8.5.10", exact: true }).click();
  await dialog.getByRole("button", { name: "验证并切换" }).click();
  await expect(page.locator(".job-detail-heading")).toBeVisible();
  await expect(page.locator(".job-detail-heading")).toContainText(
    "切换 PHP 版本",
  );
  await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
    timeout: 40000,
  });
  await page.keyboard.press("Escape");
  await expect(row).toContainText("PHP 8.5.10");
  await site.reload();
  await expect(site.locator("[data-php-runtime]")).toHaveAttribute(
    "data-php-runtime",
    "8.5.10",
  );
  await site.screenshot({
    path: path.join(shots, "php-site-actual.png"),
    fullPage: true,
    animations: "disabled",
  });
  await site.close();
  await page
    .locator("nav")
    .getByRole("button", { name: "运行环境", exact: true })
    .click();
  await expect(
    page.locator(".installed-runtime").filter({ hasText: "PHP 8.5.10" }),
  ).toBeVisible();
  await page.screenshot({
    path: path.join(shots, "php-runtime-desktop.png"),
    fullPage: true,
    animations: "disabled",
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForFunction(
    () =>
      document.querySelector(".sidebar")!.getBoundingClientRect().right <= 0,
  );
  await page.screenshot({
    path: path.join(shots, "php-runtime-mobile.png"),
    fullPage: true,
    animations: "disabled",
  });
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
  expect(errors).toEqual([]);
});

test("通过界面切换 Nginx 全局入口并恢复 Stable", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  await page
    .locator("nav")
    .getByRole("button", { name: "运行环境", exact: true })
    .click();
  for (const version of ["1.31.5", "1.30.4"]) {
    const row = page.locator(".installed-runtime").filter({ hasText: version });
    await row.getByRole("button", { name: "设为入口", exact: true }).click();
    await page
      .locator(".el-message-box")
      .getByRole("button", { name: "预检并切换", exact: true })
      .click();
    await expect(page.locator(".job-detail-heading")).toBeVisible();
    await expect(page.locator(".job-detail-heading")).toContainText(
      "切换 Nginx 入口",
    );
    await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
      timeout: 40000,
    });
    await expect(page.locator(".el-timeline")).toContainText(
      "实际 Nginx 主进程",
    );
    await page.keyboard.press("Escape");
    await expect(row).toContainText("当前入口");
  }
  await page.screenshot({
    path: path.join(shots, "nginx-current-entry.png"),
    fullPage: true,
    animations: "disabled",
  });
});
