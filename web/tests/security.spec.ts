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

test("主机安全页展示实际状态、规则预览与移动端布局", async ({ page }) => {
  test.setTimeout(90000);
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
    .getByRole("button", { name: "安全", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "安全", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("heading", { name: "防火墙规则" })).toBeVisible();
  await expect(page.getByText("nftables 可用", { exact: true })).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "SSH 安全检查" }),
  ).toBeVisible();
  await expect(page.getByText("运行中", { exact: true })).toBeVisible();
  await expect(
    page.getByText("SSH X11 转发已启用", { exact: true }),
  ).toBeVisible();
  await page.locator(".security-heading .el-switch").click();
  await page.getByRole("button", { name: "添加规则" }).click();
  await page.getByLabel("规则名称").fill("浏览器预览规则");
  await page.getByLabel("来源 CIDR").fill("10.20.30.41/24");
  await page.getByLabel("起始端口").fill("18090");
  await page.getByLabel("结束端口").fill("18091");
  await page.getByRole("button", { name: "预览 nftables" }).click();
  const dialog = page.getByRole("dialog", { name: "nftables 候选配置" });
  await expect(dialog).toContainText(
    "10.20.30.0/24 tcp dport 18090-18091 accept",
  );
  await expect(dialog).toContainText("tcp dport { 22, 80, 443, 19443 } accept");
  await dialog.getByRole("button", { name: "我已检查" }).click();
  await expect(dialog).toBeHidden();
  await page.screenshot({
    path: path.resolve("../docs/screenshots/security-desktop.png"),
    animations: "disabled",
    fullPage: true,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByRole("button", { name: "应用规则" })).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "SSH 安全检查" }),
  ).toBeVisible();
  await page.screenshot({
    path: path.resolve("../docs/screenshots/security-mobile.png"),
    animations: "disabled",
    fullPage: true,
  });
  expect(errors).toEqual([]);
});
