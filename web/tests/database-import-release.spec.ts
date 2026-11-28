import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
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
test("SQL 成功上传清理、确认保护、桌面手机及原任务保留", async ({ page }) => {
  test.setTimeout(180000);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("/");
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  const reports = [];
  for (const [index, fixture] of fixtures.entries()) {
    const platform = index ? "mobile" : "desktop";
    await page.setViewportSize({
      width: index ? 390 : 1440,
      height: index ? 844 : 1080,
    });
    if (!index)
      await page
        .locator("nav")
        .getByRole("button", { name: "数据库", exact: true })
        .click();
    const section = page.locator(".sql-import-section");
    await expect(section.locator(".import-row").first()).toBeVisible();
    const first = section
      .locator(".el-pager li")
      .filter({ hasText: /^\s*1\s*$/ });
    if (await first.count()) await first.click();
    const row = section.locator('[data-import-id="' + fixture.import.id + '"]');
    for (let n = 0; n < 40 && !(await row.count()); n++) {
      const next = section.locator(".btn-next");
      await expect(next).toBeEnabled();
      const old = await section
        .locator(".import-row")
        .first()
        .getAttribute("data-import-id");
      await next.click();
      await expect(section.locator(".import-row").first()).not.toHaveAttribute(
        "data-import-id",
        old!,
      );
    }
    const alreadyReleased = (await row.textContent())?.includes("源文件已清理");
    let release: unknown = { state: "released", repeated: true };
    if (!alreadyReleased) {
      await expect(row).toContainText("已完成");
      await row
        .getByRole("button", { name: "清理上传文件", exact: true })
        .click();
      const dialog = page.getByRole("dialog", {
        name: "清理 SQL 上传文件",
        exact: true,
      });
      await expect(dialog).toContainText(fixture.import.sha256);
      await expect(dialog).toContainText(fixture.import.job_id);
      const submit = dialog.getByRole("button", {
        name: "清理上传文件",
        exact: true,
      });
      await expect(submit).toBeDisabled();
      await dialog
        .getByLabel("确认清理数据库名", { exact: true })
        .fill("wrong");
      await expect(submit).toBeDisabled();
      await dialog.getByRole("button", { name: "取消", exact: true }).click();
      await expect(dialog).not.toBeVisible();
      await expect(row).toContainText("已完成");
      await row
        .getByRole("button", { name: "清理上传文件", exact: true })
        .click();
      await dialog
        .getByLabel("确认清理数据库名", { exact: true })
        .fill(fixture.import.name);
      await expect(submit).toBeEnabled();
      await dialog.screenshot({
        path: path.resolve(
          "../docs/screenshots/sql-release-" + platform + ".png",
        ),
        animations: "disabled",
      });
      const result = page.waitForResponse(
        (r) =>
          r.url().endsWith("/imports/" + fixture.import.id + "/release") &&
          r.request().method() === "POST",
      );
      await submit.click();
      const response = await result;
      expect(response.status()).toBe(200);
      release = await response.json();
      await expect(dialog).not.toBeVisible();
    }
    await expect(row).toContainText("源文件已清理");
    await expect(
      row.getByRole("button", { name: "清理上传文件", exact: true }),
    ).toHaveCount(0);
    await row.getByRole("button", { name: "查看任务", exact: true }).click();
    await expect(
      page.getByText(fixture.import.job_id, { exact: true }),
    ).toBeVisible();
    await expect(page.locator(".job-detail-heading")).toContainText("已完成");
    await page.keyboard.press("Escape");
    const db = (
      await (await page.request.get("/api/databases")).json()
    ).databases.find((d: any) => d.id === fixture.database.id);
    expect(db.status).toBe("ready");
    reports.push({
      platform,
      import_id: fixture.import.id,
      database_id: db.id,
      release,
    });
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(index ? 390 : 1440);
  }
  await page.reload();
  for (const r of reports) {
    expect(
      (
        await (
          await page.request.get("/api/databases/imports/" + r.import_id)
        ).json()
      ).state,
    ).toBe("released");
  }
  expect(errors).toEqual([]);
  fs.writeFileSync(
    "../.local/sql-import-release-browser.json",
    JSON.stringify({ reports, errors }, null, 2),
  );
});
