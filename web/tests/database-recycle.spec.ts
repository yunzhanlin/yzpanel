import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { randomUUID } from "node:crypto";
const access = JSON.parse(
  fs.readFileSync(
    "/Volumes/MacSSD/MacData/PanelDev/private/access.json",
    "utf8",
  ),
);
const fixtures = JSON.parse(
  fs.readFileSync("../.local/database-recycle-acceptance.json", "utf8"),
).results;
test.use({ screenshot: "off", actionTimeout: 20000 });
test("数据库回收与账号依赖顺序、恢复原数据和手机确认", async ({ page }) => {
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
  const section = page.locator(".database-items-section");
  async function apiJob(endpoint: string, body: any) {
    const r = await page.request.post("/api" + endpoint, {
      data: body,
      headers: {
        "X-CSRF-Token": csrf,
        Origin: "http://127.0.0.1:19100",
        "Idempotency-Key": randomUUID(),
      },
    });
    expect(r.status()).toBe(202);
    const j = await r.json();
    await expect
      .poll(
        async () =>
          (await (await page.request.get("/api/jobs/" + j.job_id)).json())
            .state,
        { timeout: 60000 },
      )
      .toBe("succeeded");
    return j.job_id;
  }
  async function waitJob(posted: Promise<any>, title: string) {
    const r = await posted;
    expect(r.status()).toBe(202);
    const j = await r.json();
    await expect(page.getByText(j.job_id, { exact: true })).toBeVisible();
    await expect(page.locator(".job-detail-heading")).toContainText(title);
    await expect(page.locator(".job-detail-heading")).toContainText("已完成", {
      timeout: 60000,
    });
    await page.keyboard.press("Escape");
    return j.job_id;
  }
  async function findDB(name: string, mobile: boolean) {
    await expect(
      section
        .locator(mobile ? ".database-mobile-item" : ".el-table__body tr")
        .first(),
    ).toBeVisible();
    const row = section
      .locator(mobile ? ".database-mobile-item" : ".el-table__body tr")
      .filter({ has: page.getByText(name, { exact: true }) });
    const pager = section.locator(".el-pagination");
    if (await pager.count()) {
      await pager
        .locator(".number")
        .filter({ hasText: /^\s*1\s*$/ })
        .click();
      await expect(pager.locator(".number.is-active")).toHaveText("1");
    }
    for (let n = 0; n < 100 && (await row.count()) === 0; n++) {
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
  const results = [];
  for (const [index, f] of fixtures.entries()) {
    const mobile = !!index,
      platform = mobile ? "mobile" : "desktop",
      d = f.database;
    if (mobile) await page.setViewportSize({ width: 390, height: 844 });
    await section.getByRole("combobox", { name: "数据库列表范围", exact: true }).click();
    await page.getByRole("option", { name: "未回收", exact: true }).click();
    let row = await findDB(d.name, mobile);
    const before = await (
      await page.request.post(`/api/databases/items/${d.id}/credentials`, {
        data: {},
        headers: { "X-CSRF-Token": csrf, Origin: "http://127.0.0.1:19100" },
      })
    ).json();
    expect(typeof before.password === "string").toBe(true);
    let a = (
      await (await page.request.get("/api/databases/accounts")).json()
    ).find((a: any) => a.id === f.account_id);
    await row.getByRole("button", { name: "移入回收站", exact: true }).click();
    let dialog = page.getByRole("dialog", {
      name: "数据库回收确认",
      exact: true,
    });
    await expect(dialog).toContainText(a.name);
    await dialog
      .getByLabel("确认回收或恢复数据库名称", { exact: true })
      .fill(d.name);
    await expect(
      dialog.getByRole("button", { name: "移入回收站", exact: true }),
    ).toBeDisabled();
    await dialog.getByRole("button", { name: "取消", exact: true }).click();
    await expect(dialog).not.toBeVisible();
    const accountQuarantine = await apiJob(
      `/databases/accounts/${a.id}/quarantine`,
      { revision: a.revision, confirm_name: a.name },
    );
    await row.getByRole("button", { name: "移入回收站", exact: true }).click();
    dialog = page.getByRole("dialog", { name: "数据库回收确认", exact: true });
    await expect(dialog).toContainText("回收账号依赖");
    await expect(dialog).toContainText("先数据库，后账号");
    await dialog
      .getByLabel("确认回收或恢复数据库名称", { exact: true })
      .fill("wrong");
    await expect(
      dialog.getByRole("button", { name: "移入回收站", exact: true }),
    ).toBeDisabled();
    await dialog
      .getByLabel("确认回收或恢复数据库名称", { exact: true })
      .fill(d.name);
    await dialog.screenshot({
      path: path.resolve(
        `../docs/screenshots/database-recycle-${platform}.png`,
      ),
      animations: "disabled",
    });
    let posted = page.waitForResponse(
      (r) =>
        r.url().endsWith(`/items/${d.id}/quarantine`) &&
        r.request().method() === "POST",
    );
    await dialog
      .getByRole("button", { name: "移入回收站", exact: true })
      .click();
    const quarantine = await waitJob(posted, "回收数据库");
    row = await findDB(d.name, mobile);
    await expect(row).toContainText("已回收");
    await expect(
      row.getByRole("button", { name: "连接信息", exact: true }),
    ).toHaveCount(0);
    const accounts = page.locator(".database-account-section");
    await accounts
      .locator("label.el-radio-button")
      .filter({ hasText: "账号回收站" })
      .click();
    const accountRow = accounts.locator(`[data-account-id="${a.id}"]`);
    await expect(accountRow).toBeVisible();
    await accountRow
      .getByRole("button", { name: "恢复账号", exact: true })
      .click();
    let accountDialog = page.getByRole("dialog", {
      name: "恢复数据库账号",
      exact: true,
    });
    await expect(accountDialog).toContainText("请先恢复账号引用的数据库");
    await accountDialog
      .getByLabel("确认回收或恢复账号名称", { exact: true })
      .fill(a.name);
    await expect(
      accountDialog.getByRole("button", { name: "恢复账号", exact: true }),
    ).toBeDisabled();
    await accountDialog.screenshot({
      path: path.resolve(
        `../docs/screenshots/database-account-order-${platform}.png`,
      ),
      animations: "disabled",
    });
    await accountDialog
      .getByRole("button", { name: "取消", exact: true })
      .click();
    await expect(accountDialog).not.toBeVisible();
    await row.getByRole("button", { name: "恢复数据库", exact: true }).click();
    dialog = page.getByRole("dialog", { name: "恢复数据库", exact: true });
    await expect(dialog).toContainText("原密码");
    await dialog
      .getByLabel("确认回收或恢复数据库名称", { exact: true })
      .fill(d.name);
    await dialog.screenshot({
      path: path.resolve(
        `../docs/screenshots/database-recover-${platform}.png`,
      ),
      animations: "disabled",
    });
    posted = page.waitForResponse(
      (r) =>
        r.url().endsWith(`/items/${d.id}/recover`) &&
        r.request().method() === "POST",
    );
    await dialog
      .getByRole("button", { name: "恢复数据库", exact: true })
      .click();
    const recover = await waitJob(posted, "恢复回收数据库");
    row = await findDB(d.name, mobile);
    await expect(row).toContainText("可用");
    a = (await (await page.request.get("/api/databases/accounts")).json()).find(
      (x: any) => x.id === a.id,
    );
    const accountRestore = await apiJob(`/databases/accounts/${a.id}/restore`, {
      revision: a.revision,
      confirm_name: a.name,
    });
    const after = await (
      await page.request.post(`/api/databases/items/${d.id}/credentials`, {
        data: {},
        headers: { "X-CSRF-Token": csrf, Origin: "http://127.0.0.1:19100" },
      })
    ).json();
    expect(
      typeof after.password === "string" && after.password === before.password,
    ).toBe(true);
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(mobile ? 390 : 1440);
    results.push({
      version: f.version,
      platform,
      database_id: d.id,
      account_id: a.id,
      jobs: [accountQuarantine, quarantine, recover, accountRestore],
      original_password_preserved: true,
      account_restore_order_verified: true,
    });
  }
  expect(errors).toEqual([]);
  fs.writeFileSync(
    "../.local/database-recycle-browser.json",
    JSON.stringify({ results, errors }, null, 2),
  );
});
