import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
const access = JSON.parse(
  fs.readFileSync(
    "/Volumes/MacSSD/MacData/PanelDev/private/access.json",
    "utf8",
  ),
);
const fixtures = JSON.parse(
  fs.readFileSync("../.local/sql-import-browser.json", "utf8"),
).reports;
test.use({ screenshot: "off", actionTimeout: 20000 });
test("已有库覆盖：固定目标、暂存继续、桌面手机确认与原密码保留", async ({
  page,
}) => {
  test.setTimeout(180000);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("/");
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  const login = page.waitForResponse(
    (r) => r.url().endsWith("/api/login") && r.request().method() === "POST",
  );
  await page.getByRole("button", { name: "进入工作台" }).click();
  const csrf = (await (await login).json()).csrf;
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  await page
    .locator("nav")
    .getByRole("button", { name: "数据库", exact: true })
    .click();
  const reports = [];
  async function credentials(id: string) {
    const r = await page.request.post(
      `/api/databases/items/${id}/credentials`,
      {
        data: {},
        headers: { "X-CSRF-Token": csrf, Origin: "http://127.0.0.1:19100" },
      },
    );
    expect(r.status()).toBe(200);
    const c = await r.json();
    expect(typeof c.password === "string").toBe(true);
    return c;
  }
  for (const [index, fixture] of fixtures.entries()) {
    const mobile = !!index,
      platform = mobile ? "mobile" : "desktop";
    await page.setViewportSize({
      width: mobile ? 390 : 1440,
      height: mobile ? 844 : 1080,
    });
    const d = (
      await (await page.request.get("/api/databases")).json()
    ).databases.find((d: any) => d.id === fixture.database.id);
    const before = await credentials(d.id);
    const section = page.locator(".database-items-section");
    const selector = mobile ? ".database-mobile-item" : ".el-table__body tr";
    await expect(section.locator(selector).first()).toBeVisible();
    const row = section
      .locator(selector)
      .filter({ has: page.getByText(d.name, { exact: true }) });
    const pager = section.locator(".el-pagination");
    await pager
      .locator(".number")
      .filter({ hasText: /^\s*1\s*$/ })
      .click();
    for (let n = 0; n < 100 && (await row.count()) === 0; n++) {
      const current = Number(
        await pager.locator(".number.is-active").textContent(),
      );
      await expect(pager.locator(".btn-next")).toBeEnabled();
      await pager.locator(".btn-next").click();
      await expect(pager.locator(".number.is-active")).toHaveText(
        String(current + 1),
      );
    }
    await expect(row).toBeVisible();
    await row.screenshot({
      path: path.resolve(
        `../docs/screenshots/database-overwrite-actions-${platform}.png`,
      ),
      animations: "disabled",
    });
    await row.getByRole("button", { name: "覆盖导入", exact: true }).click();
    const dialog = page.getByRole("dialog", {
      name: "覆盖已有数据库",
      exact: true,
    });
    await expect(dialog).toContainText("已通过依赖预检");
    await expect(
      dialog.getByLabel("导入新数据库名", { exact: true }),
    ).toBeDisabled();
    await expect(
      dialog.getByLabel("导入目标实例", { exact: true }),
    ).toBeDisabled();
    await expect(dialog).toContainText("全部内容");
    await expect(dialog).toContainText("覆盖期间应用无法访问此库");
    const buffer = Buffer.from(
      "CREATE TABLE ui_replacement(id INT PRIMARY KEY,body TEXT); INSERT INTO ui_replacement VALUES(1,'覆盖导入 🌿'),(2,'原密码保留');\n",
    );
    await dialog
      .locator('input[type="file"][aria-label="SQL 文件"]')
      .setInputFiles({
        name: "overwrite.sql",
        mimeType: "application/sql",
        buffer,
      });
    const uploaded = page.waitForResponse(
      (r) =>
        /\/imports\/[a-f0-9]+\/upload$/.test(r.url()) &&
        r.request().method() === "POST",
    );
    await dialog
      .getByRole("button", { name: "上传并校验", exact: true })
      .click();
    const source = await (await uploaded).json();
    expect(source.target_database_id).toBe(d.id);
    expect(source.target_revision).toBe(d.revision);
    expect(source.sha256).toBe(
      createHash("sha256").update(buffer).digest("hex"),
    );
    await expect(dialog).toContainText("文件已上传并校验");
    // Closing a staged overwrite must preserve its target identity when resumed.
    await dialog.getByRole("button", { name: "关闭", exact: true }).click();
    await expect(dialog).not.toBeVisible();
    const imports = page.locator(".sql-import-section");
    const first = imports
      .locator(".el-pager li")
      .filter({ hasText: /^\s*1\s*$/ });
    if (await first.count()) await first.click();
    const staged = imports.locator(`[data-import-id="${source.id}"]`);
    await expect(staged).toContainText("覆盖已有库");
    await staged.getByRole("button", { name: "确认导入", exact: true }).click();
    await expect(dialog).toContainText("已通过依赖预检");
    const submit = dialog.getByRole("button", {
      name: "备份并替换数据库",
      exact: true,
    });
    await expect(submit).toBeDisabled();
    await dialog.getByLabel("确认导入数据库名", { exact: true }).fill("wrong");
    await expect(submit).toBeDisabled();
    await dialog.getByLabel("确认导入数据库名", { exact: true }).fill(d.name);
    await expect(submit).toBeEnabled();
    await dialog.screenshot({
      path: path.resolve(
        `../docs/screenshots/database-overwrite-${platform}.png`,
      ),
      animations: "disabled",
    });
    const posted = page.waitForResponse(
      (r) =>
        r.url().endsWith(`/imports/${source.id}/start`) &&
        r.request().method() === "POST",
    );
    await submit.click();
    const response = await posted;
    expect(response.status()).toBe(202);
    const job = await response.json();
    await expect(page.getByText(job.job_id, { exact: true })).toBeVisible();
    await expect(page.locator(".job-detail-heading")).toContainText(
      "覆盖导入 SQL",
    );
    await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
      timeout: 60000,
    });
    await page.keyboard.press("Escape");
    const after = (
      await (await page.request.get("/api/databases")).json()
    ).databases.find((v: any) => v.id === d.id);
    expect(after.status).toBe("ready");
    expect(after.revision).toBe(d.revision + 1);
    expect((await credentials(d.id)).password === before.password).toBe(true);
    reports.push({
      platform,
      version: fixture.version,
      database: after,
      import_id: source.id,
      job_id: job.job_id,
      sha256: source.sha256,
      original_password_preserved: true,
      staged_resume_preserved_target: true,
    });
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(mobile ? 390 : 1440);
  }
  expect(errors).toEqual([]);
  fs.writeFileSync(
    "../.local/database-overwrite-browser.json",
    JSON.stringify({ reports, errors }, null, 2),
  );
});
