import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
const access = JSON.parse(
  fs.readFileSync(
    "/Volumes/MacSSD/MacData/PanelDev/private/access.json",
    "utf8",
  ),
);
const release = "nginx-1.31.5";
test("运行环境引用保护、精确版本确认、卸载和手机恢复", async ({ page }) => {
  test.setTimeout(120000);
  page.setDefaultTimeout(15000);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("/");
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  await page
    .locator("nav")
    .getByRole("button", { name: "运行环境", exact: true })
    .click();
  const installed = (id: string) =>
    page.locator('.installed-runtime[data-release="' + id + '"]');
  const refDialog = () =>
    page
      .getByRole("dialog", { name: "运行环境引用检查" })
      .filter({ visible: true });
  await installed("php-8.4.25")
    .getByRole("button", { name: "卸载", exact: true })
    .click();
  await expect(refDialog()).toContainText("此版本仍有引用，不能卸载");
  await expect(refDialog()).toHaveCSS("opacity", "1");
  await expect(refDialog()).toHaveCSS("transform", "none");
  await expect(refDialog()).toContainText("FPM / CLI 绑定");
  await expect(
    refDialog().getByRole("button", { name: "卸载并保留副本" }),
  ).toHaveCount(0);
  await page.screenshot({
    animations: "disabled",
    path: path.resolve("../docs/screenshots/runtime-references-desktop.png"),
  });
  await refDialog().getByRole("button", { name: "关闭", exact: true }).click();
  async function confirmAction(action: string) {
    const prompt = page.locator(".el-message-box").filter({ visible: true });
    await prompt.getByRole("textbox").fill("wrong-version");
    await prompt.getByRole("button", { name: "确认执行", exact: true }).click();
    await expect(prompt).toContainText("请输入完全一致的版本标识");
    await prompt.getByRole("textbox").fill(release);
    const response = page.waitForResponse(
      (r) =>
        r.url().endsWith("/lifecycle/" + action) &&
        r.request().method() === "POST",
    );
    await prompt.getByRole("button", { name: "确认执行", exact: true }).click();
    const job = (await (await response).json()).job_id;
    await expect(page.locator(".detail-meta code")).toHaveText(job);
    await expect(page.locator(".job-detail-heading")).toBeVisible();
    await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
      timeout: 60000,
    });
    await page.keyboard.press("Escape");
    await expect(
      page.locator(".el-drawer").filter({ visible: true }),
    ).toHaveCount(0);
  }
  await installed(release)
    .getByRole("button", { name: "卸载", exact: true })
    .click();
  await confirmAction("retire");
  const copy = page.locator('.retired-item[data-release="' + release + '"]');
  await expect(copy).toBeVisible();
  await expect(installed(release)).toHaveCount(0);
  await copy.scrollIntoViewIfNeeded();
  await page.screenshot({
    animations: "disabled",
    path: path.resolve("../docs/screenshots/runtime-retired-desktop.png"),
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await copy.scrollIntoViewIfNeeded();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBeTruthy();
  await page.screenshot({
    animations: "disabled",
    path: path.resolve("../docs/screenshots/runtime-retired-mobile.png"),
  });
  await copy.getByRole("button", { name: "恢复", exact: true }).click();
  await confirmAction("restore");
  await expect(installed(release)).toBeVisible();
  await expect(copy).toHaveCount(0);
  await installed("mysql-8.4.11")
    .getByRole("button", { name: "引用", exact: true })
    .click();
  await expect(refDialog()).toContainText("此版本仍有引用，不能卸载");
  await expect(refDialog()).toHaveCSS("opacity", "1");
  await expect(refDialog()).toHaveCSS("transform", "none");
  await page.screenshot({
    animations: "disabled",
    path: path.resolve("../docs/screenshots/runtime-references-mobile.png"),
  });
  await refDialog().getByRole("button", { name: "关闭", exact: true }).click();
  await page.setViewportSize({ width: 1440, height: 1080 });
  expect(errors).toEqual([]);
  await page.getByRole("button", { name: "退出登录", exact: true }).click();
});
