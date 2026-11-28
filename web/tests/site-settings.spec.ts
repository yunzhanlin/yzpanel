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
  fs.readFileSync("../.local/site-settings-acceptance.json", "utf8"),
).site;
test("网站设置预览、实际重定向、日志、手机版和恢复", async ({ page }) => {
  test.setTimeout(120000);
  page.setDefaultTimeout(15000);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const web = await request.newContext();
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
  const row = page
    .locator(".el-table__row")
    .filter({ hasText: fixture.domain });
  const dialog = () => page.getByRole("dialog").filter({ visible: true });
  async function open() {
    await row.getByRole("button", { name: "设置", exact: true }).click();
    await expect(dialog().getByLabel("网站文档目录")).toHaveValue("app/public");
  }
  async function preview() {
    await dialog()
      .getByRole("button", { name: "生成配置预览", exact: true })
      .click();
    await expect(dialog().getByLabel("待应用网站配置")).toBeVisible();
  }
  async function apply() {
    const response = page.waitForResponse(
      (r) => r.url().endsWith("/settings") && r.request().method() === "POST",
    );
    await dialog()
      .getByRole("button", { name: "应用此配置", exact: true })
      .click();
    const job = (await (await response).json()).job_id;
    await expect(page.locator(".detail-meta code")).toHaveText(job);
    await expect(page.locator(".job-detail-heading")).toBeVisible();
    await expect(page.locator(".job-detail-heading")).toContainText(
      "更新网站配置",
    );
    await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
      timeout: 60000,
    });
    await page.keyboard.press("Escape");
  }
  await open();
  const originalDomains = await dialog()
    .getByLabel("附加域名", { exact: true })
    .inputValue();
  await dialog().getByLabel("网站文档目录").fill("../private");
  await dialog().getByRole("button", { name: "生成配置预览" }).click();
  await expect(dialog()).toContainText("文档目录需为网站根目录内的相对路径");
  await dialog().getByLabel("网站文档目录").fill("app/public");
  const alias = "browser-settings-" + Date.now() + ".localhost";
  await dialog()
    .getByLabel("附加域名", { exact: true })
    .fill(originalDomains + "\n" + alias);
  await preview();
  await expect(dialog().getByLabel("待应用网站配置")).toContainText(alias);
  await dialog().getByRole("tab", { name: "路由与代理", exact: true }).click();
  await dialog()
    .locator(".el-radio-button")
    .filter({ hasText: "重定向" })
    .click();
  await expect(
    dialog().getByRole("radio", { name: "重定向", exact: true }),
  ).toBeChecked();
  await expect(
    dialog().getByRole("button", { name: "应用此配置" }),
  ).toBeDisabled();
  await dialog()
    .getByLabel("重定向目标地址")
    .fill("https://browser.example.test");
  await dialog()
    .locator(".el-form-item")
    .filter({ hasText: "重定向状态码" })
    .locator(".el-select__wrapper")
    .click();
  await page
    .getByRole("option", { name: "302 · 临时跳转", exact: true })
    .click();
  await dialog()
    .getByRole("checkbox", { name: "保留原路径和查询参数" })
    .check();
  await preview();
  await expect(dialog().getByLabel("待应用网站配置")).toContainText(
    'return 302 "https://browser.example.test$request_uri"',
  );
  await expect(page.locator(".el-message")).toHaveCount(0);
  await page.screenshot({
    path: path.resolve("../docs/screenshots/site-settings-preview.png"),
    animations: "disabled",
  });
  await apply();
  const redirected = await web.get("http://127.0.0.1:19101/browser/path?q=1", {
    headers: { Host: alias },
    maxRedirects: 0,
  });
  expect(redirected.status()).toBe(302);
  expect(redirected.headers()["location"]).toBe(
    "https://browser.example.test/browser/path?q=1",
  );
  // Search must also find the newly bound alias.
  await page.getByLabel("搜索网站", { exact: true }).fill(alias);
  await expect(row).toBeVisible();
  await open();
  await page.setViewportSize({ width: 390, height: 844 });
  await dialog().getByRole("tab", { name: "路由与代理", exact: true }).click();
  await expect(dialog().getByLabel("重定向目标地址")).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBeTruthy();
  await page.screenshot({
    path: path.resolve("../docs/screenshots/site-settings-mobile.png"),
    fullPage: true,
    animations: "disabled",
  });
  await dialog()
    .locator(".el-radio-button")
    .filter({ hasText: "网站文件" })
    .click();
  await expect(
    dialog().getByRole("radio", { name: "网站文件", exact: true }),
  ).toBeChecked();
  await dialog().getByRole("tab", { name: "域名与目录", exact: true }).click();
  await dialog().getByLabel("附加域名", { exact: true }).fill(originalDomains);
  await preview();
  await apply();
  const direct = await web.get(
    "http://127.0.0.1:19101/post/41?token=browser-private-check",
    { headers: { Host: fixture.domain }, maxRedirects: 0 },
  );
  expect(direct.status()).toBe(200);
  expect((await direct.json()).id).toBe("41");
  await page.setViewportSize({ width: 1440, height: 1080 });
  await page.getByLabel("搜索网站", { exact: true }).fill(fixture.domain);
  await open();
  await dialog()
    .getByRole("tab", { name: "访问与错误日志", exact: true })
    .click();
  await expect(dialog().getByLabel("网站日志内容")).toContainText("/post/41");
  await expect(dialog().getByLabel("网站日志内容")).not.toContainText(
    "browser-private-check",
  );
  await page.screenshot({
    path: path.resolve("../docs/screenshots/site-settings-logs.png"),
    animations: "disabled",
  });
  await dialog().getByRole("button", { name: "关闭", exact: true }).click();
  await web.dispose();
  expect(errors).toEqual([]);
  await page.getByRole("button", { name: "退出登录" }).click();
  await expect(page.getByRole("button", { name: "进入工作台" })).toBeVisible();
});
