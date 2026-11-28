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
  fs.readFileSync("../.local/account-recycle-acceptance.json", "utf8"),
).results;
test.use({ screenshot: "off", actionTimeout: 20000 });
test("数据库账号引用预览、回收站与恢复原启停状态", async ({ page }) => {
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
  const section = page.locator(".database-account-section");
  async function findRow(id: string) {
    const row = section.locator(`[data-account-id="${id}"]`);
    await expect(section.locator(".account-row").first()).toBeVisible();
    const firstPager = section.locator(".el-pagination");
    if (await firstPager.count()) {
      await firstPager
        .locator(".number")
        .filter({ hasText: /^\s*1\s*$/ })
        .click();
      await expect(firstPager.locator(".number.is-active")).toHaveText("1");
    }
    for (let n = 0; n < 50 && (await row.count()) === 0; n++) {
      const pager = section.locator(".el-pagination");
      const next = pager.locator(".btn-next");
      await expect(next).toBeEnabled();
      const current = Number(
        await pager.locator(".number.is-active").textContent(),
      );
      await next.click();
      await expect(pager.locator(".number.is-active")).toHaveText(
        String(current + 1),
      );
    }
    await expect(row).toBeVisible();
    return row;
  }
  async function waitJob(posted: Promise<any>, title: string) {
    const response = await posted;
    expect(response.status()).toBe(202);
    const j = await response.json();
    await expect(page.getByText(j.job_id, { exact: true })).toBeVisible();
    await expect(page.locator(".job-detail-heading")).toContainText(title);
    await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
      timeout: 60000,
    });
    await page.keyboard.press("Escape");
    // Task polling and the account-list refresh are independent. Old trash rows
    // can already be visible while the just-recycled account has not arrived.
    const refreshed = await page.waitForResponse(
      (r) =>
        r.url().endsWith("/api/databases/accounts") &&
        r.request().method() === "GET" &&
        r.status() === 200,
    );
    await refreshed.finished();
    await page.evaluate(
      () =>
        new Promise<void>((resolve) => requestAnimationFrame(() => resolve())),
    );
    return j.job_id;
  }
  const results = [];
  for (const [index, fixture] of fixtures.entries()) {
    if (index) await page.setViewportSize({ width: 390, height: 844 });
    const platform = index ? "mobile" : "desktop",
      a = fixture.account,
      jobs = [];
    await section
      .locator("label.el-radio-button")
      .filter({ hasText: "使用中" })
      .click();
    let row = await findRow(a.id);
    const before = await (
      await page.request.post(`/api/databases/accounts/${a.id}/credentials`, {
        data: {},
        headers: { "X-CSRF-Token": csrf, Origin: "http://127.0.0.1:19100" },
      })
    ).json();
    expect(typeof before.password === "string").toBe(true);
    // Reuse the regular account operation on mobile, then prove restore keeps it disabled.
    if (index && before.enabled) {
      await row.getByRole("button", { name: "停用", exact: true }).click();
      const prompt = page.locator(".el-message-box");
      await prompt.locator("input").fill(a.name);
      const posted = page.waitForResponse(
        (r) =>
          r.url().endsWith(`/accounts/${a.id}/disable`) &&
          r.request().method() === "POST",
      );
      await prompt
        .getByRole("button", { name: "停用账号", exact: true })
        .click();
      jobs.push(await waitJob(posted, "停用数据库账号"));
      await expect(row).toContainText("已停用");
    }
    await row.getByRole("button", { name: "移入回收站", exact: true }).click();
    let dialog = page.getByRole("dialog", {
      name: "数据库账号回收确认",
      exact: true,
    });
    await expect(dialog).toContainText(a.username);
    await expect(dialog).toContainText(
      index ? /原状态：\s*停用/ : /原状态：\s*启用/,
    );
    const confirm = dialog.getByLabel("确认回收或恢复账号名称", {
      exact: true,
    });
    await confirm.fill("wrong");
    await expect(
      dialog.getByRole("button", { name: "移入回收站", exact: true }),
    ).toBeDisabled();
    await confirm.fill(a.name);
    await dialog.screenshot({
      path: path.resolve(`../docs/screenshots/account-recycle-${platform}.png`),
      animations: "disabled",
    });
    let posted = page.waitForResponse(
      (r) =>
        r.url().endsWith(`/accounts/${a.id}/quarantine`) &&
        r.request().method() === "POST",
    );
    await dialog
      .getByRole("button", { name: "移入回收站", exact: true })
      .click();
    jobs.push(await waitJob(posted, "回收数据库账号"));
    row = await findRow(a.id);
    await expect(row).toContainText("已回收");
    await expect(
      row.getByRole("button", { name: "连接信息", exact: true }),
    ).toHaveCount(0);
    await row.getByRole("button", { name: "恢复账号", exact: true }).click();
    dialog = page.getByRole("dialog", { name: "恢复数据库账号", exact: true });
    if (index) await expect(dialog).toContainText("恢复后仍保持停用");
    await dialog
      .getByLabel("确认回收或恢复账号名称", { exact: true })
      .fill(a.name);
    await dialog.screenshot({
      path: path.resolve(`../docs/screenshots/account-restore-${platform}.png`),
      animations: "disabled",
    });
    posted = page.waitForResponse(
      (r) =>
        r.url().endsWith(`/accounts/${a.id}/restore`) &&
        r.request().method() === "POST",
    );
    await dialog.getByRole("button", { name: "恢复账号", exact: true }).click();
    jobs.push(await waitJob(posted, "恢复数据库账号"));
    row = await findRow(a.id);
    await expect(row).toContainText(index ? "已停用" : "已启用");
    if (index && before.enabled) {
      await row.getByRole("button", { name: "启用", exact: true }).click();
      const prompt = page.locator(".el-message-box");
      await prompt.locator("input").fill(a.name);
      posted = page.waitForResponse(
        (r) =>
          r.url().endsWith(`/accounts/${a.id}/enable`) &&
          r.request().method() === "POST",
      );
      await prompt
        .getByRole("button", { name: "启用账号", exact: true })
        .click();
      jobs.push(await waitJob(posted, "启用数据库账号"));
    }
    const after = await (
      await page.request.post(`/api/databases/accounts/${a.id}/credentials`, {
        data: {},
        headers: { "X-CSRF-Token": csrf, Origin: "http://127.0.0.1:19100" },
      })
    ).json();
    expect(
      typeof after.password === "string" && after.password === before.password,
    ).toBe(true);
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(index ? 390 : 1440);
    results.push({
      platform,
      version: fixture.version,
      account_id: a.id,
      jobs,
      original_password_preserved: true,
      disabled_restore_verified: !!index,
    });
  }
  expect(errors).toEqual([]);
  fs.writeFileSync(
    "../.local/account-recycle-browser.json",
    JSON.stringify({ results, errors }, null, 2),
  );
});
