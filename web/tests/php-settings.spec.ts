import { test, expect, request } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
const access = JSON.parse(
  fs.readFileSync(
    "/Volumes/MacSSD/MacData/PanelDev/private/access.json",
    "utf8",
  ),
);
const fixture = JSON.parse(
  fs.readFileSync("../.local/php-settings-acceptance.json", "utf8"),
).site;
test("独立 PHP 参数、FPM 预览、实际生效和手机恢复", async ({ page }) => {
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
    .getByRole("button", { name: "网站", exact: true })
    .click();
  await page.getByLabel("搜索网站", { exact: true }).fill(fixture.domain);
  const row = () =>
    page.locator(".el-table__row").filter({ hasText: fixture.domain });
  const dialog = () => page.getByRole("dialog").filter({ visible: true });
  async function open() {
    await row().getByRole("button", { name: "设置", exact: true }).click();
    await expect(dialog().getByLabel("网站文档目录")).toBeVisible();
    await dialog().getByRole("tab", { name: "PHP 参数", exact: true }).click();
  }
  const input = (label: string) =>
    dialog()
      .locator(".el-form-item")
      .filter({ hasText: label })
      .locator("input");
  async function apply() {
    await dialog()
      .getByRole("button", { name: "生成配置预览", exact: true })
      .click();
    await expect(
      dialog().getByLabel("候选 FPM 配置", { exact: true }),
    ).toBeVisible();
    const response = page.waitForResponse(
      (r) => r.url().endsWith("/settings") && r.request().method() === "POST",
    );
    await dialog()
      .getByRole("button", { name: "应用此配置", exact: true })
      .click();
    const job = (await (await response).json()).job_id;
    await expect(page.locator(".detail-meta code")).toHaveText(job);
    await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
      timeout: 60000,
    });
    await page.keyboard.press("Escape");
    await expect(
      page.locator(".el-drawer").filter({ visible: true }),
    ).toHaveCount(0);
  }
  const web = await request.newContext();
  async function actual() {
    const r = await web.get("http://127.0.0.1:19101/parameters.php", {
      headers: { Host: fixture.domain },
    });
    expect(r.status()).toBe(200);
    return r.json();
  }
  await open();
  await expect(input("内存限制（MiB）")).toHaveValue("256");
  await input("内存限制（MiB）").fill("384");
  await input("内存限制（MiB）").blur();
  await dialog()
    .getByRole("button", { name: "生成配置预览", exact: true })
    .click();
  await expect(
    dialog().getByLabel("候选 FPM 配置", { exact: true }),
  ).toContainText("memory_limit] = 384M");
  await expect(
    dialog().getByLabel("当前 FPM 配置", { exact: true }),
  ).toContainText("memory_limit] = 256M");
  await dialog()
    .getByLabel("候选 FPM 配置", { exact: true })
    .scrollIntoViewIfNeeded();
  for (const label of ["当前 FPM 配置", "候选 FPM 配置"]) {
    await dialog()
      .getByLabel(label, { exact: true })
      .evaluate((el) => (el.scrollTop = el.scrollHeight));
  }
  await expect(
    dialog().getByRole("button", { name: "应用此配置", exact: true }),
  ).toBeInViewport();
  await page.screenshot({
    animations: "disabled",
    path: path.resolve("../docs/screenshots/php-settings-preview.png"),
  });
  await apply();
  expect((await actual()).memory).toBe("384M");
  await page.setViewportSize({ width: 390, height: 844 });
  await row().getByRole("button", { name: "设置", exact: true }).click();
  await expect(dialog().getByLabel("网站文档目录")).toBeVisible();
  await dialog().getByRole("tab", { name: "PHP 参数", exact: true }).click();
  await expect(input("内存限制（MiB）")).toHaveValue("384");
  await input("内存限制（MiB）").fill("256");
  await input("内存限制（MiB）").blur();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBeTruthy();
  await expect(
    dialog().getByRole("button", { name: "生成配置预览", exact: true }),
  ).toBeInViewport();
  await page.screenshot({
    animations: "disabled",
    path: path.resolve("../docs/screenshots/php-settings-mobile.png"),
  });
  await apply();
  expect((await actual()).memory).toBe("256M");
  expect(errors).toEqual([]);
  await web.dispose();
  await page.setViewportSize({ width: 1440, height: 1080 });
  await page.getByRole("button", { name: "退出登录", exact: true }).click();
});
