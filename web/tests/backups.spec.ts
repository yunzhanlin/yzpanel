import { test, expect } from "@playwright/test";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const access = JSON.parse(
  fs.readFileSync(
    "/Volumes/MacSSD/MacData/PanelDev/private/access.json",
    "utf8",
  ),
);

test.use({ screenshot: "off", actionTimeout: 20000 });

test("备份中心汇总数据库与网站产物并校验下载", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto("/");
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await page
    .locator("nav")
    .getByRole("button", { name: "备份", exact: true })
    .click();

  await expect(page.getByRole("heading", { name: "备份中心" })).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "面板整包备份" }),
  ).toBeVisible();
  await expect(page.getByText(/控制面快照 · schema 21/).first()).toBeVisible();
  await page.getByRole("button", { name: "创建加密整包" }).click();
  const system = page.getByRole("dialog", { name: "创建面板加密整包" });
  await expect(system).toContainText("面板不会保留");
  await system
    .getByLabel("整包恢复密码", { exact: true })
    .fill("Browser-test-only-2026");
  await system
    .getByLabel("再次输入整包恢复密码", { exact: true })
    .fill("mismatch-password");
  await expect(
    system.getByRole("button", { name: "加密并创建" }),
  ).toBeDisabled();
  await system.getByRole("button", { name: "取消" }).click();
  await expect(page.getByRole("heading", { name: "远端存储" })).toBeVisible();
  await expect(page.getByText("原生 SQL 逻辑备份")).toBeVisible();
  await expect(page.getByText("不跟随链接的 ZIP")).toBeVisible();
  await expect(page.getByText("已核验", { exact: true }).first()).toBeVisible();
  await page.getByRole("button", { name: "添加 WebDAV" }).click();
  const webdav = page.getByRole("dialog", { name: "添加 WebDAV" });
  await expect(webdav.getByLabel("WebDAV 地址")).toBeVisible();
  await expect(webdav).toContainText("公网地址必须使用 HTTPS");
  await webdav.screenshot({
    path: path.resolve("../docs/screenshots/backups-webdav-dialog.png"),
    animations: "disabled",
  });
  await webdav.getByRole("button", { name: "取消" }).click();
  const response = await page.request.get("/api/backups");
  expect(response.status()).toBe(200);
  const data = await response.json();
  const site = data.backups.find(
    (item: { kind: string }) => item.kind === "site",
  );
  const siteCount = data.backups.filter(
    (item: { kind: string }) => item.kind === "site",
  ).length;
  expect(site).toBeTruthy();
  const download = await page.request.get(
    `/api/backups/sites/${site.id}/download`,
  );
  expect(download.status()).toBe(200);
  expect(
    crypto
      .createHash("sha256")
      .update(await download.body())
      .digest("hex"),
  ).toBe(site.sha256);

  await page.locator(".backup-page").screenshot({
    path: path.resolve("../docs/screenshots/backups-desktop.png"),
    animations: "disabled",
  });
  await page.getByText("网站", { exact: true }).last().click();
  await expect(page.locator(".backup-list .el-table__row")).toHaveCount(
    Math.min(siteCount, 12),
  );
  await page
    .locator(".backup-list .el-table__row")
    .first()
    .getByRole("button", { name: "恢复" })
    .click();
  const restore = page.getByRole("dialog", { name: "恢复网站文件" });
  await expect(restore).toContainText("先保留");
  await restore.getByRole("button", { name: "取消" }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.locator(".backup-card").first()).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
  await page.screenshot({
    path: path.resolve("../docs/screenshots/backups-mobile.png"),
    animations: "disabled",
  });
  expect(errors).toEqual([]);
  fs.writeFileSync(
    "../.local/backups-browser.json",
    JSON.stringify(
      { desktop: true, mobile: true, site_download_sha256: true, errors },
      null,
      2,
    ),
  );
});
