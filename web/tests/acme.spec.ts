import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import https from "node:https";
import { execFileSync } from "node:child_process";
const dev = "/Volumes/MacSSD/MacData/PanelDev";
const acmeTrust = execFileSync(
  path.join(dev, "tools/lima/bin/limactl"),
  [
    "shell",
    "--workdir=/workspace",
    "panel-dev",
    "curl",
    "--fail",
    "--silent",
    "--show-error",
    "--cacert",
    "/etc/panel/acme/pebble-ca.pem",
    "https://localhost:15000/roots/0",
  ],
  {
    encoding: "utf8",
    env: { ...process.env, LIMA_HOME: path.join(dev, "lima") },
  },
);
const access = JSON.parse(
  fs.readFileSync(
    "/Volumes/MacSSD/MacData/PanelDev/private/access.json",
    "utf8",
  ),
);
const fixture = JSON.parse(
  fs.readFileSync("../.local/acme-acceptance.json", "utf8"),
).site;
test.use({ screenshot: "off" });
test("自动证书申请、真实 HTTPS、续期开关及手机表单", async ({ page }) => {
  test.setTimeout(180000);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("/");
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  const recovery = await page.evaluate(async (siteID: string) => {
    const sites = await (await fetch("/api/sites")).json();
    if (
      sites.find((site: { id: string }) => site.id === siteID)?.status !==
      "needs_attention"
    )
      return "";
    const jobs = await (await fetch("/api/jobs")).json();
    const job = jobs.find(
      (item: { site_id: string; kind: string; state: string }) =>
        item.site_id === siteID &&
        item.kind === "configure_site" &&
        ["failed", "needs_attention"].includes(item.state),
    );
    if (!job) throw new Error("没有可核对的站点配置任务");
    const me = await (await fetch("/api/me")).json();
    const response = await fetch(`/api/jobs/${job.id}/retry`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": me.csrf },
      body: "{}",
    });
    if (!response.ok) throw new Error(await response.text());
    return job.id as string;
  }, fixture.id);
  if (recovery) {
    await expect
      .poll(
        async () =>
          await page.evaluate(async (jobID: string) => {
            const job = await (await fetch(`/api/jobs/${jobID}`)).json();
            return job.state;
          }, recovery),
        { timeout: 60000 },
      )
      .toBe("succeeded");
    await page.reload();
    await expect(
      page.getByRole("heading", { name: "服务器总览" }),
    ).toBeVisible();
  }
  await page
    .locator("nav")
    .getByRole("button", { name: "SSL 证书", exact: true })
    .click();
  const manager = page.locator(".acme-manager");
  const row = () =>
    manager.locator(".el-table__row").filter({ hasText: fixture.domain });
  const dialog = () => page.getByRole("dialog").filter({ visible: true });
  await expect(row()).toBeVisible();
  const before = await page.evaluate(
    async (id: string) =>
      (await fetch("/api/sites/" + id + "/settings")).json(),
    fixture.id,
  );
  await manager
    .getByRole("button", { name: "申请自动证书", exact: true })
    .click();
  await expect(
    dialog().getByText("已确认当前 CA 服务条款", { exact: true }),
  ).toBeVisible();
  await expect(dialog().getByLabel("CA 联系邮箱", { exact: true })).toHaveValue(
    "acceptance@example.test",
  );
  await expect(
    dialog().getByLabel("CA 联系邮箱", { exact: true }),
  ).toHaveAttribute("readonly", "");
  await dialog()
    .getByRole("button", { name: "提交证书订单", exact: true })
    .click();
  await expect(
    dialog().getByRole("alert").filter({ hasText: "请选择网站" }),
  ).toBeVisible();
  await dialog()
    .locator(".el-select")
    .filter({ has: page.getByLabel("申请证书的网站", { exact: true }) })
    .click();
  await page.getByRole("option").filter({ hasText: fixture.domain }).click();
  await expect(dialog().locator(".acme-domains")).toContainText(
    fixture.settings.domains[0],
  );
  const response = page.waitForResponse(
    (r) =>
      r.url().endsWith("/api/acme/orders") && r.request().method() === "POST",
  );
  await dialog()
    .getByRole("button", { name: "提交证书订单", exact: true })
    .click();
  const result = await (await response).json();
  expect(typeof result.job_id).toBe("string");
  await expect(page.locator(".detail-meta code")).toHaveText(result.job_id);
  await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
    timeout: 90000,
  });
  await page.keyboard.press("Escape");
  await expect(
    page.locator(".el-drawer").filter({ visible: true }),
  ).toHaveCount(0);
  await page.getByRole("button", { name: "刷新数据", exact: true }).click();
  const current = await page.evaluate(
    async (id: string) =>
      (await fetch("/api/sites/" + id + "/settings")).json(),
    fixture.id,
  );
  const certificates = await page.evaluate(async () =>
    (await fetch("/api/certificates")).json(),
  );
  const certificate = certificates.find(
    (c: { id: string }) => c.id === current.settings.tls.certificate_id,
  );
  expect(certificate.id).not.toBe(before.settings.tls.certificate_id);
  for (const domain of [fixture.domain, ...fixture.settings.domains]) {
    const actual = await new Promise<{ status: number; fingerprint: string }>(
      (resolve, reject) => {
        const req = https.get(
          {
            hostname: "127.0.0.1",
            port: 19102,
            servername: domain,
            headers: { Host: domain },
            ca: acmeTrust,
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
        req.setTimeout(8000, () => req.destroy(new Error("TLS timeout")));
      },
    );
    expect(actual).toEqual({
      status: 200,
      fingerprint: certificate.fingerprint,
    });
  }
  const renewal = () =>
    row().getByRole("switch", {
      name: fixture.domain + " 自动续期",
      exact: true,
    });
  await expect(renewal()).toBeChecked();
  await row().locator(".el-switch").click();
  await expect(renewal()).not.toBeChecked();
  await expect(row()).toContainText("自动续期已暂停");
  await row().locator(".el-switch").click();
  await expect(renewal()).toBeChecked();
  await expect(row()).toContainText("每天检查");
  await page.screenshot({
    path: path.resolve("../docs/screenshots/acme-desktop.png"),
    animations: "disabled",
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await row().getByRole("button", { name: "立即续期", exact: true }).click();
  await expect(
    dialog().getByText("已确认当前 CA 服务条款", { exact: true }),
  ).toBeVisible();
  await expect(
    dialog().getByRole("button", { name: "提交证书订单", exact: true }),
  ).toBeInViewport();
  await expect(dialog().locator(".acme-domains")).toContainText(fixture.domain);
  await page.screenshot({
    path: path.resolve("../docs/screenshots/acme-mobile.png"),
    animations: "disabled",
  });
  await dialog().getByRole("button", { name: "取消", exact: true }).click();
  await expect(dialog()).toHaveCount(0);
  expect(errors).toEqual([]);
  fs.writeFileSync(
    "../.local/acme-browser.json",
    JSON.stringify(
      {
        order: result.job_id,
        certificate,
        site: fixture.id,
        verified_tls: true,
        mobile: true,
        errors,
      },
      null,
      2,
    ),
  );
});
