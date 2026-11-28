import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

const access = JSON.parse(
  fs.readFileSync(
    "/Volumes/MacSSD/MacData/PanelDev/private/access.json",
    "utf8",
  ),
);

test.use({ screenshot: "off", actionTimeout: 20000 });

test("计划任务创建编辑删除、运行记录与响应式布局", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto("/");
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  const login = page.waitForResponse(
    (response) =>
      response.url().endsWith("/api/login") &&
      response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "进入工作台" }).click();
  const csrf = (await (await login).json()).csrf;
  await page
    .locator("nav")
    .getByRole("button", { name: "计划任务", exact: true })
    .click();

  await expect(
    page.getByRole("heading", { name: "计划任务", exact: true, level: 2 }),
  ).toBeVisible();
  await expect(page.getByRole("heading", { name: "执行记录" })).toBeVisible();
  await expect(
    page.getByText("M13 MySQL 8.0 验收", { exact: true }).first(),
  ).toBeVisible();
  await expect(
    page.getByText("M13 MySQL 8.4 验收", { exact: true }).first(),
  ).toBeVisible();
  await expect(
    page.getByText("SHA-256", { exact: false }).first(),
  ).toBeVisible();

  const name = `浏览器计划 ${Date.now()}`;
  await page.getByRole("button", { name: "创建计划任务" }).click();
  let dialog = page.getByRole("dialog", { name: "创建计划任务" });
  await expect(dialog).toContainText("只有新的备份成功且完成 SHA-256 核验后");
  await expect(dialog).toContainText("成功后发送到远端");
  await dialog.locator(".el-select").first().click();
  await page.getByRole("option", { name: "Shell 脚本" }).click();
  await expect(dialog).toContainText("panel-task 非登录用户运行");
  await expect(dialog.getByLabel("Shell 脚本")).toHaveValue(/计划任务运行正常/);
  await expect(dialog.getByLabel("超时时间")).toHaveValue("30");
  await dialog.screenshot({
    path: path.resolve("../docs/screenshots/schedules-shell-dialog.png"),
    animations: "disabled",
  });
  await dialog.getByRole("button", { name: "取消" }).click();

  await page.getByRole("button", { name: "创建计划任务" }).click();
  dialog = page.getByRole("dialog", { name: "创建计划任务" });
  await dialog.getByLabel("任务名称").fill(name);
  const createdResponse = page.waitForResponse(
    (response) =>
      response.url().endsWith("/api/schedules") &&
      response.request().method() === "POST",
  );
  await dialog.getByRole("button", { name: "保存计划" }).click();
  expect((await createdResponse).status()).toBe(201);
  const created = await (await page.request.get("/api/schedules")).json();
  const item = created.schedules.find(
    (value: { name: string }) => value.name === name,
  );
  expect(item).toBeTruthy();

  const row = page
    .locator(".schedule-list .el-table__row")
    .filter({ hasText: name });
  await expect(row).toBeVisible();
  await row.getByRole("button", { name: "编辑" }).click();
  dialog = page.getByRole("dialog", { name: "编辑计划任务" });
  const updatedResponse = page.waitForResponse(
    (response) =>
      response.url().endsWith(`/api/schedules/${item.id}`) &&
      response.request().method() === "PUT",
  );
  await dialog.getByRole("button", { name: "保存计划" }).click();
  expect((await updatedResponse).status()).toBe(200);
  await expect(dialog).toBeHidden();
  await expect(page.locator(".el-message")).toHaveCount(0, { timeout: 5000 });
  const stale = await page.request.put(`/api/schedules/${item.id}`, {
    data: item,
    headers: {
      "X-CSRF-Token": csrf,
      Origin: "http://127.0.0.1:19100",
    },
  });
  expect(stale.status()).toBe(409);

  await page.locator(".schedule-page").screenshot({
    path: path.resolve("../docs/screenshots/schedules-desktop.png"),
    animations: "disabled",
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(
    page.locator(".schedule-card").filter({ hasText: name }),
  ).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
  await page.screenshot({
    path: path.resolve("../docs/screenshots/schedules-mobile.png"),
    animations: "disabled",
  });

  const card = page.locator(".schedule-card").filter({ hasText: name });
  await card.getByRole("button", { name: "删除" }).click();
  const prompt = page.getByRole("dialog", { name: "删除计划任务" });
  await prompt.getByRole("textbox").fill(name);
  const deletedResponse = page.waitForResponse(
    (response) =>
      response.url().endsWith(`/api/schedules/${item.id}`) &&
      response.request().method() === "DELETE",
  );
  await prompt.getByRole("button", { name: "删除", exact: true }).click();
  expect((await deletedResponse).status()).toBe(200);
  await expect(
    page.locator(".schedule-card").filter({ hasText: name }),
  ).toHaveCount(0);
  expect(errors).toEqual([]);
  fs.writeFileSync(
    "../.local/schedules-browser.json",
    JSON.stringify(
      {
        desktop: true,
        mobile: true,
        created_edited_deleted: true,
        stale_revision_rejected: true,
        successful_runs_visible: true,
        errors,
      },
      null,
      2,
    ),
  );
});
