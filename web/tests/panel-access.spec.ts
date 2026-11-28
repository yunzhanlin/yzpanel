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

test("面板 HTTPS 入口、访问网段、配置预览与移动端布局", async ({ page }) => {
  test.setTimeout(90000);
  page.setDefaultTimeout(15000);
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));

  await page.goto("/");
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  await page
    .locator("nav")
    .getByRole("button", { name: "面板设置", exact: true })
    .click();

  await expect(page.getByRole("heading", { name: "面板设置" })).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "HTTPS 已启用" }),
  ).toBeVisible();
  await expect(
    page.getByText("https://panel.localhost:19443", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("switch", { name: "启用面板 HTTPS" }),
  ).toBeChecked();
  await expect(page.getByLabel("管理域名", { exact: true })).toHaveValue(
    "panel.localhost",
  );

  const cidrs = page.getByLabel("允许访问的 IP 网段", { exact: true });
  await cidrs.fill("10.0.0.1/8\n10.0.0.0/8");
  await page.getByRole("button", { name: "预览 Nginx 配置" }).click();
  const dialog = page.getByRole("dialog", { name: "面板入口配置预览" });
  await expect(dialog).toContainText("listen 127.0.0.1:19443 ssl;");
  await expect(dialog).toContainText("ssl_protocols TLSv1.2 TLSv1.3;");
  await expect(dialog).toContainText("allow 10.0.0.0/8;");
  await dialog.getByRole("button", { name: "我已检查" }).click();

  await cidrs.fill("127.0.0.1");
  await page.getByRole("button", { name: "预览 Nginx 配置" }).click();
  await expect(page.locator(".el-message").last()).toContainText("CIDR");
  await cidrs.fill("10.0.0.1/8\n10.0.0.0/8");
  const saved = page.waitForResponse(
    (response) =>
      response.url().endsWith("/api/panel-access") &&
      response.request().method() === "PUT",
  );
  await page.getByRole("button", { name: "保存并验证" }).click();
  expect((await saved).status()).toBe(200);
  await expect(page.locator(".el-message").last()).toContainText(
    "HTTPS 管理入口已验证并生效",
  );
  await expect(cidrs).toHaveValue("10.0.0.0/8");

  await expect(page.locator(".el-message")).toHaveCount(0, { timeout: 10000 });

  await page.screenshot({
    path: path.resolve("../docs/screenshots/panel-access-desktop.png"),
    animations: "disabled",
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(
    page.getByRole("heading", { name: "HTTPS 已启用" }),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "保存并验证" })).toBeVisible();
  await page.screenshot({
    path: path.resolve("../docs/screenshots/panel-access-mobile.png"),
    animations: "disabled",
    fullPage: true,
  });
  expect(errors).toEqual([]);
});
