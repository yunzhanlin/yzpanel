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
  fs.readFileSync("../.local/database-download-acceptance.json", "utf8"),
).samples as { id: string; bytes: number; sha256: string; version: string }[];
test.use({ screenshot: "off" });
test("SQL 备份原生大文件下载、精确摘要及手机入口", async ({ page }) => {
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
    .getByRole("button", { name: "数据库", exact: true })
    .click();
  const section = page.locator("section.panel-card").filter({
    has: page.getByRole("heading", { name: "数据库备份", exact: true }),
  });
  await expect(section).toBeVisible();
  // The section heading renders before the database request completes.
  await expect(section.getByRole("link").first()).toBeVisible();
  const folder = path.resolve("../.local/sql-browser");
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  fs.chmodSync(folder, 0o700);
  const verified = [];
  async function fetchBackup(b: (typeof fixtures)[number]) {
    const link = () =>
      section.locator(`[data-backup-id="${b.id}"]`).filter({ visible: true });
    const prev = section.locator(".btn-prev");
    while ((await prev.count()) && (await prev.isEnabled())) await prev.click();
    for (let i = 0; i < 30 && !(await link().count()); i++) {
      const next = section.locator(".btn-next");
      expect(await next.isEnabled()).toBe(true);
      await next.click();
    }
    await expect(link()).toBeVisible();
    const downloaded = page.waitForEvent("download");
    await link().click();
    const file = await downloaded;
    expect(file.suggestedFilename()).toMatch(/\.sql$/);
    const target = path.join(folder, b.id + ".sql");
    await file.saveAs(target);
    fs.chmodSync(target, 0o600);
    expect(await file.failure()).toBeNull();
    expect(fs.statSync(target).size).toBe(b.bytes);
    const hash = createHash("sha256");
    for await (const chunk of fs.createReadStream(target)) hash.update(chunk);
    expect(hash.digest("hex")).toBe(b.sha256);
    verified.push({
      id: b.id,
      bytes: b.bytes,
      version: b.version,
      sha256: b.sha256,
      native_download: true,
    });
  }
  await fetchBackup(fixtures.find((b) => b.version === "8.0.46")!);
  await section.screenshot({
    path: path.resolve("../docs/screenshots/database-download-desktop.png"),
    animations: "disabled",
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await fetchBackup(fixtures.find((b) => b.version === "8.4.11")!);
  await section.screenshot({
    path: path.resolve("../docs/screenshots/database-download-mobile.png"),
    animations: "disabled",
  });
  expect(errors).toEqual([]);
  fs.writeFileSync(
    "../.local/database-download-browser.json",
    JSON.stringify({ verified, mobile: true, errors }, null, 2),
  );
});
