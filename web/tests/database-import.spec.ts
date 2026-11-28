import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
const access = JSON.parse(
  fs.readFileSync(
    "/Volumes/MacSSD/MacData/PanelDev/private/access.json",
    "utf8",
  ),
);
test.use({ screenshot: "off" });
test("SQL 上传、确认新库、桌面和手机导入任务", async ({ page }) => {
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
  const servers = (await (await page.request.get("/api/databases")).json())
    .servers;
  const reports = [];
  for (const [index, version] of ["8.0.46", "8.4.11"].entries()) {
    if (index) await page.setViewportSize({ width: 390, height: 844 });
    const platform = index ? "mobile" : "desktop";
    await page.getByRole("button", { name: "导入 SQL", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "导入到新数据库" });
    await expect(dialog).toBeVisible();
    const server = servers.find(
      (s: any) => s.release_id === "mysql-" + version && s.status === "running",
    );
    await dialog.locator(".el-select").click();
    await page
      .getByRole("option", {
        name: server.name + " · " + server.release_id,
        exact: true,
      })
      .click();
    const name = "ui_sql_" + Date.now();
    await dialog.getByLabel("导入新数据库名", { exact: true }).fill(name);
    const buffer = Buffer.from(
      "CREATE TABLE messages(id INT PRIMARY KEY,body TEXT); INSERT INTO messages VALUES(1,'浏览器真实 SQL 导入 🌿');\n",
    );
    await dialog
      .locator('input[type="file"][aria-label="SQL 文件"]')
      .setInputFiles({
        name: "sample.sql",
        mimeType: "application/sql",
        buffer,
      });
    await dialog
      .getByRole("button", { name: "上传并校验", exact: true })
      .click();
    await expect(dialog).toContainText("文件已上传并校验");
    await expect(
      dialog.getByRole("button", { name: "创建新库并导入" }),
    ).toBeDisabled();
    await dialog.getByLabel("确认导入数据库名", { exact: true }).fill(name);
    await dialog.screenshot({
      path: path.resolve("../docs/screenshots/sql-import-" + platform + ".png"),
      animations: "disabled",
    });
    const submitted = page.waitForResponse(
      (r) => r.url().endsWith("/start") && r.request().method() === "POST",
    );
    await dialog
      .getByRole("button", { name: "创建新库并导入", exact: true })
      .click();
    const started = await (await submitted).json();
    await expect(page.getByText(started.job_id, { exact: true })).toBeVisible();
    await expect(page.locator(".job-detail-heading")).toContainText("导入 SQL");
    await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
      timeout: 60000,
    });
    await page.keyboard.press("Escape");
    const imports = await (
      await page.request.get("/api/databases/imports")
    ).json();
    const imported = imports.find((v: any) => v.name === name);
    const data = await (await page.request.get("/api/databases")).json();
    const db = data.databases.find(
      (v: any) => v.name === name && v.server_id === server.id,
    );
    expect(db.status).toBe("ready");
    expect(imported.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(imported.bytes).toBe(buffer.length);
    reports.push({ platform, version, import: imported, database: db });
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(index ? 390 : 1440);
  }
  // Removing a pending upload is a real reversible cancellation without a task.
  await page.getByRole("button", { name: "导入 SQL", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "导入到新数据库" });
  const cancelName = "ui_cancel_" + Date.now();
  await dialog.getByLabel("导入新数据库名", { exact: true }).fill(cancelName);
  await dialog
    .locator('input[type="file"][aria-label="SQL 文件"]')
    .setInputFiles({
      name: "cancel.sql",
      mimeType: "application/sql",
      buffer: Buffer.from("SELECT 1;\n"),
    });
  await dialog.getByRole("button", { name: "上传并校验", exact: true }).click();
  await expect(dialog).toContainText("文件已上传并校验");
  await dialog.getByRole("button", { name: "关闭", exact: true }).click();
  const row = page.locator(".import-row").filter({ hasText: cancelName });
  await row.getByRole("button", { name: "移除", exact: true }).click();
  await page
    .locator(".el-message-box")
    .getByRole("button", { name: "移除上传", exact: true })
    .click();
  await expect(row).toHaveCount(0);
  fs.writeFileSync(
    "../.local/sql-import-browser.json",
    JSON.stringify({ reports, cancelled_upload: cancelName, errors }, null, 2),
  );
  expect(errors).toEqual([]);
});
