import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
const access = JSON.parse(
  fs.readFileSync(
    "/Volumes/MacSSD/MacData/PanelDev/private/access.json",
    "utf8",
  ),
);
test("浏览器创建 MySQL 实例、数据库、备份、迁移和移动端", async ({ page }) => {
  test.setTimeout(180000);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("/");
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  await page
    .locator("nav")
    .getByRole("button", { name: "数据库", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "MySQL 实例", exact: true }),
  ).toBeVisible();
  const initial = await (await page.request.get("/api/databases")).json();
  const port =
    Math.max(13306, ...initial.servers.map((s: { port: number }) => s.port)) +
    1;
  const instance = "浏览器验收 " + Date.now();
  const db = "browser_" + Date.now();
  async function job(name: string) {
    await expect(page.locator(".job-detail-heading")).toContainText(name);
    await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
      timeout: 90000,
    });
    await page.keyboard.press("Escape");
  }
  await page.getByRole("button", { name: "创建实例", exact: true }).click();
  let dialog = page.getByRole("dialog");
  await dialog.getByLabel("实例名称", { exact: true }).fill(instance);
  await dialog.getByRole("spinbutton").fill(String(port));
  await dialog.getByRole("button", { name: "创建实例", exact: true }).click();
  await job("创建 MySQL 实例");
  let instanceRow = page
    .locator(".database-instance")
    .filter({ hasText: instance });
  await expect(instanceRow).toContainText("运行正常", { timeout: 15000 });
  await page.getByRole("button", { name: "创建数据库", exact: true }).click();
  dialog = page.getByRole("dialog");
  await dialog.locator(".el-select__wrapper").click();
  const source = initial.servers.find(
    (s: { release_id: string }) => s.release_id === "mysql-8.0.46",
  );
  await page
    .getByRole("option", { name: source.name + " · 8.0.46", exact: true })
    .click();
  await dialog.getByLabel("数据库名称", { exact: true }).fill(db);
  await dialog.getByRole("button", { name: "创建数据库", exact: true }).click();
  await job("创建数据库");
  let dbRow = page
    .locator(".database-items-table .el-table__row")
    .filter({ hasText: db })
    .filter({ hasText: source.name });
  await expect(dbRow).toContainText("可用", { timeout: 15000 });
  await dbRow.getByRole("button", { name: "备份", exact: true }).click();
  await job("备份数据库");
  await dbRow.getByRole("button", { name: "迁移至 8.4" }).click();
  dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("暂停源实例写入");
  await dialog.locator(".el-select__wrapper").click();
  await page
    .getByRole("option", { name: instance + " · " + port, exact: true })
    .click();
  await dialog.getByLabel("迁移确认数据库名称", { exact: true }).fill(db);
  await dialog.getByRole("button", { name: "开始迁移", exact: true }).click();
  await job("迁移 MySQL 数据库");
  await expect(
    page
      .locator(".database-items-table .el-table__row")
      .filter({ hasText: db })
      .filter({ hasText: instance }),
  ).toContainText("可用", { timeout: 15000 });
  await page.evaluate(() => scrollTo(0, 0));
  await page.screenshot({
    path: path.resolve("../docs/screenshots/mysql-desktop.png"),
    fullPage: true,
    animations: "disabled",
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(
    page
      .locator(".database-mobile-list")
      .first()
      .getByRole("button", { name: "连接信息" })
      .first(),
  ).toBeVisible();
  await page.evaluate(() => scrollTo(0, 0));
  await page.screenshot({
    path: path.resolve("../docs/screenshots/mysql-mobile.png"),
    fullPage: true,
    animations: "disabled",
  });
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
  await page.setViewportSize({ width: 1440, height: 1080 });
  await instanceRow.getByRole("button", { name: "停止", exact: true }).click();
  await page
    .locator(".el-message-box")
    .getByRole("button", { name: "停止", exact: true })
    .click();
  await job("停止 MySQL 实例");
  await expect(instanceRow).toContainText("已停止", { timeout: 15000 });
  const state = await (await page.request.get("/api/databases")).json();
  fs.writeFileSync(
    path.resolve("../.local/mysql-browser-acceptance.json"),
    JSON.stringify(
      {
        instance: state.servers.find(
          (s: { name: string }) => s.name === instance,
        ),
        database: db,
        checks: [
          "UI instance creation",
          "UI database creation",
          "backup",
          "8.0 to 8.4 migration",
          "mobile layout",
          "stop persisted",
        ],
        errors,
      },
      null,
      2,
    ),
  );
  expect(errors).toEqual([]);
});
