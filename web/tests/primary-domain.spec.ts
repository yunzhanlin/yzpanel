import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
const dev = "/Volumes/MacSSD/MacData/PanelDev";
const access = JSON.parse(
  fs.readFileSync(path.join(dev, "private/access.json"), "utf8"),
);
test.use({ screenshot: "off" });
test("自定义主域名建站、手机表单和标准端口设置", async ({ page }) => {
  test.setTimeout(150000);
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
  await page.getByRole("button", { name: "创建网站", exact: true }).click();
  const dialog = () => page.getByRole("dialog").filter({ visible: true });
  const slug = "domain-ui-" + Date.now();
  const domain = "www." + slug + ".example.test";
  const name = "浏览器正式主域名验收";
  await dialog().getByLabel("网站名称", { exact: true }).fill(name);
  await dialog().getByLabel("站点标识", { exact: true }).fill(slug);
  await dialog().getByLabel("主域名", { exact: true }).fill(domain);
  await expect(dialog().locator(".domain-preview")).toContainText(
    "http://" + domain + ":19101",
  );
  await page.screenshot({
    path: path.resolve("../docs/screenshots/primary-domain-desktop.png"),
    animations: "disabled",
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(
    dialog().getByRole("button", { name: "创建网站", exact: true }),
  ).toBeInViewport();
  await page.screenshot({
    path: path.resolve("../docs/screenshots/primary-domain-mobile.png"),
    animations: "disabled",
  });
  const created = page.waitForResponse(
    (r) => r.url().endsWith("/api/sites") && r.request().method() === "POST",
  );
  await dialog().getByRole("button", { name: "创建网站", exact: true }).click();
  const job = (await (await created).json()).job_id;
  await expect(page.locator(".detail-meta code")).toHaveText(job);
  await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
    timeout: 60000,
  });
  await page.keyboard.press("Escape");
  const actual = await page.request.get("http://127.0.0.1:19101/", {
    headers: { Host: domain },
  });
  expect(actual.status()).toBe(200);
  expect(await actual.text()).toContain(name);
  await page.getByLabel("搜索网站", { exact: true }).fill(domain);
  const row = () => page.locator(".el-table__row").filter({ hasText: domain });
  await row().getByRole("button", { name: "设置", exact: true }).click();
  await expect(dialog().getByLabel("网站文档目录")).toBeVisible();
  const toggle = () =>
    dialog()
      .locator(".el-switch")
      .filter({
        has: page.getByRole("switch", { name: "标准网站端口", exact: true }),
      });
  await expect(
    dialog().getByRole("switch", { name: "标准网站端口", exact: true }),
  ).not.toBeChecked();
  await toggle().click();
  await page.screenshot({
    path: path.resolve("../docs/screenshots/standard-ingress-mobile.png"),
    animations: "disabled",
  });
  await dialog()
    .getByRole("button", { name: "生成配置预览", exact: true })
    .click();
  await expect(dialog()).toContainText("listen 0.0.0.0:80;");
  await expect(dialog()).toContainText("listen [::]:80;");
  const applied = page.waitForResponse(
    (r) => r.url().endsWith("/settings") && r.request().method() === "POST",
  );
  await dialog()
    .getByRole("button", { name: "应用此配置", exact: true })
    .click();
  const changed = (await (await applied).json()).job_id;
  await expect(page.locator(".detail-meta code")).toHaveText(changed);
  await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
    timeout: 60000,
  });
  await page.keyboard.press("Escape");
  for (const address of ["127.0.0.1", "[::1]"]) {
    const body = execFileSync(
      path.join(dev, "tools/lima/bin/limactl"),
      [
        "shell",
        "--workdir=/workspace",
        "panel-dev",
        "curl",
        "--noproxy",
        "*",
        "--fail",
        "--silent",
        "--show-error",
        "--max-time",
        "5",
        "-H",
        "Host: " + domain,
        "http://" + address + "/",
      ],
      {
        encoding: "utf8",
        env: { ...process.env, LIMA_HOME: path.join(dev, "lima") },
      },
    );
    expect(body).toContain(name);
  }
  const link = row().getByRole("link", { name: domain + " ↗", exact: true });
  await expect(link).toHaveAttribute("href", "http://" + domain);
  expect(errors).toEqual([]);
  fs.writeFileSync(
    "../.local/primary-domain-browser.json",
    JSON.stringify(
      {
        domain,
        slug,
        create_job: job,
        settings_job: changed,
        standard_ipv4_ipv6: true,
        mobile: true,
        errors,
      },
      null,
      2,
    ),
  );
});
