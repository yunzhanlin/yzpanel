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
  fs.readFileSync("../.local/sql-import-acceptance.json", "utf8"),
).results;
test.use({ screenshot: "off", actionTimeout: 20000 });
test("数据库账号创建、权限、密码更新、停用启用及手机操作", async ({ page }) => {
  test.setTimeout(180000);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("/");
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  await page
    .locator("nav")
    .getByRole("button", { name: "数据库", exact: true })
    .click();
  const data = await (await page.request.get("/api/databases")).json();
  const results = [];
  async function waitJob(response: Promise<any>, title: string) {
    const r = await response;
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
  for (const [index, version] of ["8.0.46", "8.4.11"].entries()) {
    if (index) await page.setViewportSize({ width: 390, height: 844 });
    const platform = index ? "mobile" : "desktop";
    const fixture = fixtures.find((f: any) => f.version === version);
    const db = data.databases.find((d: any) => d.id === fixture.database_id);
    const server = data.servers.find((s: any) => s.id === db.server_id);
    const name = "浏览器账号 " + version + " " + Date.now();
    await page.getByRole("button", { name: "创建账号", exact: true }).click();
    let dialog = page.getByRole("dialog", {
      name: "创建数据库账号",
      exact: true,
    });
    await dialog
      .locator(".el-select")
      .filter({ has: page.getByLabel("账号所属实例", { exact: true }) })
      .click();
    await page
      .getByRole("option", {
        name: server.name + " · " + server.release_id,
        exact: true,
      })
      .click();
    await dialog.getByLabel("数据库账号名称", { exact: true }).fill(name);
    await dialog
      .locator(".el-select")
      .filter({ has: page.getByLabel("账号授权数据库", { exact: true }) })
      .click();
    await page.getByRole("option", { name: db.name, exact: true }).click();
    await dialog
      .getByRole("heading", { name: "创建数据库账号", exact: true })
      .click();
    await dialog.locator("label.el-radio").filter({ hasText: "只读" }).click();
    await dialog.screenshot({
      path: path.resolve(
        "../docs/screenshots/database-account-create-" + platform + ".png",
      ),
      animations: "disabled",
    });
    let posted = page.waitForResponse(
      (r) =>
        r.url().endsWith("/api/databases/accounts") &&
        r.request().method() === "POST",
    );
    await dialog.getByRole("button", { name: "创建账号", exact: true }).click();
    const createJob = await waitJob(posted, "创建数据库账号");
    let a = (
      await (await page.request.get("/api/databases/accounts")).json()
    ).find((a: any) => a.name === name);
    const row = page.locator(`[data-account-id="${a.id}"]`);
    await expect(row).toContainText("已启用");
    await expect(row).toContainText("只读");
    await row.getByRole("button", { name: "连接信息", exact: true }).click();
    dialog = page.getByRole("dialog", {
      name: "数据库账号连接信息",
      exact: true,
    });
    const password = dialog.getByLabel("MySQL 账号密码", { exact: true });
    expect((await password.inputValue()).length).toBe(64);
    await expect(password).toHaveAttribute("type", "password");
    expect(
      await dialog.getByLabel("MySQL 账号用户名", { exact: true }).inputValue(),
    ).toBe(a.username);
    await page.keyboard.press("Escape");
    await expect(dialog).not.toBeVisible();
    await row.getByRole("button", { name: "权限", exact: true }).click();
    dialog = page.getByRole("dialog", { name: "修改数据库权限", exact: true });
    await dialog.locator("label.el-radio").filter({ hasText: "读写" }).click();
    await dialog.getByLabel("确认权限账号名称", { exact: true }).fill(name);
    await dialog.screenshot({
      path: path.resolve(
        "../docs/screenshots/database-account-permissions-" + platform + ".png",
      ),
      animations: "disabled",
    });
    posted = page.waitForResponse(
      (r) =>
        r.url().endsWith(`/accounts/${a.id}/permissions`) &&
        r.request().method() === "POST",
    );
    await dialog.getByRole("button", { name: "应用权限", exact: true }).click();
    const permissionsJob = await waitJob(posted, "修改数据库权限");
    await expect(row).toContainText("读写");
    const jobs = [createJob, permissionsJob];
    for (const [button, confirm, title, endpoint] of [
      ["更新密码", "生成新密码", "更新数据库账号密码", "rotate-password"],
      ["停用", "停用账号", "停用数据库账号", "disable"],
      ["启用", "启用账号", "启用数据库账号", "enable"],
    ]) {
      await row.getByRole("button", { name: button, exact: true }).click();
      const prompt = page.locator(".el-message-box");
      await prompt.locator("input").fill(name);
      posted = page.waitForResponse(
        (r) =>
          r.url().endsWith(`/accounts/${a.id}/${endpoint}`) &&
          r.request().method() === "POST",
      );
      await prompt.getByRole("button", { name: confirm, exact: true }).click();
      jobs.push(await waitJob(posted, title));
      await expect(row).toContainText(
        endpoint === "disable" ? "已停用" : "已启用",
      );
    }
    a = (await (await page.request.get("/api/databases/accounts")).json()).find(
      (x: any) => x.id === a.id,
    );
    expect(a.status).toBe("ready");
    expect(a.enabled).toBe(true);
    expect(a.role).toBe("readwrite");
    expect(a.database_ids).toEqual([db.id]);
    results.push({ platform, version, account: a, jobs });
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(index ? 390 : 1440);
  }
  fs.writeFileSync(
    "../.local/database-accounts-browser.json",
    JSON.stringify({ results, errors }, null, 2),
  );
  expect(errors).toEqual([]);
});
