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
  fs.readFileSync("../.local/php-extensions-acceptance.json", "utf8"),
).site;
test("PHP 扩展按精确版本核对、网站独立停用和手机启用", async ({ page }) => {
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
  const dialog = () => page.getByRole("dialog").filter({ visible: true });
  const rt = page.locator('.installed-runtime[data-release="php-8.4.25"]');
  await rt.getByRole("button", { name: "独立扩展", exact: true }).click();
  await expect(dialog()).toContainText("已安装并核对");
  await expect(dialog()).toContainText("no-debug-non-zts-20240924");
  await expect(dialog()).toContainText("6.3.0");
  await expect(
    dialog().locator(".el-loading-mask").filter({ visible: true }),
  ).toHaveCount(0);
  await expect(dialog()).toHaveCSS("opacity", "1");
  await page.screenshot({
    animations: "disabled",
    path: path.resolve("../docs/screenshots/php-extensions-installed.png"),
  });
  await dialog().getByRole("button", { name: "关闭", exact: true }).click();
  await page
    .locator("nav")
    .getByRole("button", { name: "网站", exact: true })
    .click();
  await page.getByLabel("搜索网站", { exact: true }).fill(fixture.domain);
  const row = () =>
    page.locator(".el-table__row").filter({ hasText: fixture.domain });
  async function open() {
    await row().getByRole("button", { name: "设置", exact: true }).click();
    await expect(dialog().getByLabel("网站文档目录")).toBeVisible();
    await dialog().getByRole("tab", { name: "PHP 参数", exact: true }).click();
  }
  async function apply() {
    await dialog()
      .getByRole("button", { name: "生成配置预览", exact: true })
      .click();
    await expect(
      dialog().getByLabel("候选 FPM 配置", { exact: true }),
    ).toBeVisible();
    const res = page.waitForResponse(
      (r) => r.url().endsWith("/settings") && r.request().method() === "POST",
    );
    await dialog()
      .getByRole("button", { name: "应用此配置", exact: true })
      .click();
    const job = (await (await res).json()).job_id;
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
    const r = await web.get("http://127.0.0.1:19101/extensions.php", {
      headers: { Host: fixture.domain },
    });
    expect(r.status()).toBe(200);
    return r.json();
  }
  await open();
  await expect(
    dialog().getByRole("checkbox", { name: "redis 6.3.0", exact: true }),
  ).toBeChecked();
  await dialog()
    .locator("label.el-checkbox")
    .filter({ hasText: "redis 6.3.0" })
    .click();
  await expect(
    dialog().getByRole("checkbox", { name: "redis 6.3.0", exact: true }),
  ).not.toBeChecked();
  await apply();
  expect((await actual()).redis).toBe(false);
  await page.setViewportSize({ width: 390, height: 844 });
  await open();
  await expect(
    dialog().getByRole("checkbox", { name: "redis 6.3.0", exact: true }),
  ).not.toBeChecked();
  await dialog()
    .locator("label.el-checkbox")
    .filter({ hasText: "redis 6.3.0" })
    .click();
  await expect(
    dialog().getByRole("checkbox", { name: "redis 6.3.0", exact: true }),
  ).toBeChecked();
  await expect(
    dialog().getByRole("button", { name: "生成配置预览", exact: true }),
  ).toBeInViewport();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBeTruthy();
  await page.screenshot({
    animations: "disabled",
    path: path.resolve("../docs/screenshots/php-extensions-mobile.png"),
  });
  await apply();
  expect((await actual()).redis).toBe("6.3.0");
  expect(errors).toEqual([]);
  await web.dispose();
  await page.setViewportSize({ width: 1440, height: 1080 });
  await page.getByRole("button", { name: "退出登录", exact: true }).click();
});
