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

test("历史监控、服务状态、告警与响应式设置", async ({ page }) => {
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
    .getByRole("button", { name: "监控", exact: true })
    .click();

  await expect(page.getByRole("heading", { name: "系统监控" })).toBeVisible();
  await expect(page.locator(".monitor-actions .el-select")).toBeVisible();
  await expect(page.getByRole("heading", { name: "CPU 使用率" })).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "内存使用趋势" }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "磁盘使用趋势" }),
  ).toBeVisible();
  await expect(page.getByRole("heading", { name: "网络速率" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "受管服务" })).toBeVisible();
  await expect(page.getByText(/43 项状态一致/)).toBeVisible();
  const nginx = page.locator(".service-group").filter({
    has: page.getByText("Nginx", { exact: true }),
  });
  await expect(nginx).toContainText("实际 运行中");
  await expect(nginx).toContainText("期望 运行中");
  await expect(page.locator(".alert-row.resolved").first()).toBeVisible();

  const historyRequest = page.waitForResponse((response) =>
    response.url().includes("/api/monitor/history?range=6h"),
  );
  await page.locator(".monitor-actions .el-select").click();
  await page.getByRole("option", { name: "6 小时" }).click();
  expect((await historyRequest).status()).toBe(200);

  const before = await (await page.request.get("/api/monitor/settings")).json();
  await page.getByRole("button", { name: "阈值与保留" }).click();
  const dialog = page.getByRole("dialog", { name: "监控阈值与保留周期" });
  await expect(dialog).toContainText("缩短保留周期");
  await dialog.screenshot({
    path: path.resolve("../docs/screenshots/monitoring-settings-desktop.png"),
    animations: "disabled",
  });
  const saved = page.waitForResponse(
    (response) =>
      response.url().endsWith("/api/monitor/settings") &&
      response.request().method() === "PUT",
  );
  await dialog.getByRole("button", { name: "保存设置" }).click();
  expect((await saved).status()).toBe(200);
  const stale = await page.request.put("/api/monitor/settings", {
    data: before,
    headers: {
      "X-CSRF-Token": csrf,
      Origin: "http://127.0.0.1:19100",
    },
  });
  expect(stale.status()).toBe(409);

  await page.locator(".monitor-page").screenshot({
    path: path.resolve("../docs/screenshots/monitoring-desktop.png"),
    animations: "disabled",
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.locator(".monitor-summary").scrollIntoViewIfNeeded();
  await expect(page.getByRole("heading", { name: "系统监控" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "受管服务" })).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
  await page.screenshot({
    path: path.resolve("../docs/screenshots/monitoring-mobile.png"),
    animations: "disabled",
  });
  await page.locator(".service-card").scrollIntoViewIfNeeded();
  await page.locator(".service-card").screenshot({
    path: path.resolve("../docs/screenshots/monitoring-services-mobile.png"),
    animations: "disabled",
  });
  expect(errors).toEqual([]);
  fs.writeFileSync(
    "../.local/monitoring-browser.json",
    JSON.stringify(
      {
        desktop: true,
        mobile: true,
        stale_revision_rejected: true,
        managed_services: 43,
        resolved_service_alert_visible: true,
        errors,
      },
      null,
      2,
    ),
  );
});
