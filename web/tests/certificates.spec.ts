import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import https from "node:https";
const access = JSON.parse(
  fs.readFileSync(
    "/Volumes/MacSSD/MacData/PanelDev/private/access.json",
    "utf8",
  ),
);
const fixture = JSON.parse(
  fs.readFileSync("../.local/certificates-acceptance.json", "utf8"),
).static;
const material = path.resolve("../.local/tls-fixtures");
test.use({ screenshot: "off" });
test("证书上传校验、站点 HTTPS 绑定、真实 TLS 与手机设置", async ({ page }) => {
  test.setTimeout(150000);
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
    .getByRole("button", { name: "SSL 证书", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "SSL 证书", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "上传证书", exact: true }).click();
  const dialog = () => page.getByRole("dialog").filter({ visible: true });
  const name = "浏览器 HTTPS 验收 " + Date.now();
  await dialog().getByLabel("证书名称", { exact: true }).fill(name);
  await dialog()
    .getByLabel("选择证书文件", { exact: true })
    .setInputFiles(path.join(material, "browser.pem"));
  await dialog()
    .getByLabel("选择私钥文件", { exact: true })
    .setInputFiles(path.join(material, "first.key"));
  await dialog()
    .getByRole("button", { name: "检查并保存", exact: true })
    .click();
  await expect(dialog().getByRole("alert")).toContainText("不匹配");
  await dialog()
    .getByLabel("选择私钥文件", { exact: true })
    .setInputFiles(path.join(material, "browser.key"));
  const uploadResponse = page.waitForResponse(
    (r) =>
      r.url().endsWith("/api/certificates") && r.request().method() === "POST",
  );
  await dialog()
    .getByRole("button", { name: "检查并保存", exact: true })
    .click();
  const certificate = await (await uploadResponse).json();
  expect(Boolean(certificate.id)).toBe(true);
  expect(JSON.stringify(certificate).includes("BEGIN ")).toBe(false);
  await expect(dialog()).toHaveCount(0);
  await expect(
    page.locator(".el-table__row").filter({ hasText: name }),
  ).toBeVisible();
  await page.screenshot({
    path: path.resolve("../docs/screenshots/certificates-desktop.png"),
    animations: "disabled",
  });
  await page.getByRole("button", { name: "刷新数据", exact: true }).click();
  await expect(
    page.locator(".el-table__row").filter({ hasText: name }),
  ).toBeVisible();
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
    await dialog()
      .getByRole("tab", { name: "SSL / HTTPS", exact: true })
      .click();
  }
  async function apply() {
    await dialog()
      .getByRole("button", { name: "生成配置预览", exact: true })
      .click();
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
  async function actual() {
    return await new Promise<{ status: number; fingerprint: string }>(
      (resolve, reject) => {
        const req = https.get(
          {
            hostname: "127.0.0.1",
            port: 19102,
            path: "/",
            servername: fixture.domain,
            headers: { Host: fixture.domain },
            ca: fs.readFileSync(path.join(material, "ca.pem")),
            rejectUnauthorized: true,
          },
          (res) => {
            const cert = (
              res.socket as import("node:tls").TLSSocket
            ).getPeerCertificate();
            res.resume();
            res.on("end", () =>
              resolve({
                status: res.statusCode!,
                fingerprint: cert.fingerprint256
                  .replaceAll(":", "")
                  .toLowerCase(),
              }),
            );
          },
        );
        req.on("error", reject);
        req.setTimeout(8000, () =>
          req.destroy(new Error("TLS request timeout")),
        );
      },
    );
  }
  await open();
  await dialog()
    .locator(".el-select")
    .filter({ has: page.getByLabel("站点证书", { exact: true }) })
    .click();
  await page.getByRole("option").filter({ hasText: name }).click();
  await apply();
  expect(await actual()).toEqual({
    status: 200,
    fingerprint: certificate.fingerprint,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await open();
  await expect(
    dialog().getByRole("switch", { name: "启用 HTTPS", exact: true }),
  ).toBeChecked();
  await expect(
    dialog().getByRole("switch", { name: "强制 HTTPS", exact: true }),
  ).toBeChecked();
  await page.screenshot({
    path: path.resolve("../docs/screenshots/certificates-mobile.png"),
    animations: "disabled",
  });
  await dialog()
    .locator(".el-switch")
    .filter({
      has: page.getByRole("switch", { name: "强制 HTTPS", exact: true }),
    })
    .click();
  await apply();
  expect(await actual()).toEqual({
    status: 200,
    fingerprint: certificate.fingerprint,
  });
  await open();
  await dialog()
    .locator(".el-switch")
    .filter({
      has: page.getByRole("switch", { name: "强制 HTTPS", exact: true }),
    })
    .click();
  await apply();
  expect(await actual()).toEqual({
    status: 200,
    fingerprint: certificate.fingerprint,
  });
  expect(errors).toEqual([]);
  fs.writeFileSync(
    "../.local/certificates-browser.json",
    JSON.stringify(
      { certificate, site: fixture.id, verified_tls: true, mobile: true },
      null,
      2,
    ),
  );
});
