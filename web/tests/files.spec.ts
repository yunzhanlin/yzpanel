import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
const access = JSON.parse(
  fs.readFileSync(
    "/Volumes/MacSSD/MacData/PanelDev/private/access.json",
    "utf8",
  ),
);
const fixture = JSON.parse(
  fs.readFileSync("../.local/file-acceptance.json", "utf8"),
).site;
test.use({ actionTimeout: 20000 });
test("文件管理完整浏览器操作、编辑冲突和移动端恢复", async ({ page }) => {
  test.setTimeout(150000);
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
    .getByRole("button", { name: "文件", exact: true })
    .click();
  await page
    .getByLabel("文件管理站点", { exact: true })
    .selectOption(fixture.id);
  const folder = "browser-" + Date.now();
  const row = (name: string) =>
    page.locator(".file-row[data-file]").filter({
      has: page.locator(".file-name button").filter({
        hasText: new RegExp(
          "^" + name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "$",
        ),
      }),
    });
  const dialog = () => page.getByRole("dialog").filter({ visible: true });
  async function create(kind: string, dest: string, text?: string) {
    await page.getByRole("button", { name: "新建", exact: true }).click();
    await page.getByRole("menuitem", { name: kind, exact: true }).click();
    await dialog().getByLabel("文件目标路径").fill(dest);
    if (text !== undefined)
      await dialog().getByLabel("文件文本内容").fill(text);
    await dialog().getByRole("button", { name: "确认操作" }).click();
    await expect(dialog()).toHaveCount(0);
  }
  async function more(name: string, kind: string) {
    await row(name)
      .getByRole("button", { name: "更多操作 " + name, exact: true })
      .click();
    await page.getByRole("menuitem", { name: kind, exact: true }).click();
  }
  await create("新建文件夹", folder);
  await page.getByLabel("搜索当前目录", { exact: true }).fill(folder);
  await page.getByRole("button", { name: "搜索", exact: true }).click();
  await row(folder).getByRole("button", { name: "打开", exact: true }).click();
  await create("新建文件", folder + "/readme.txt", "浏览器创建的中文文件\n");
  await expect(row("readme.txt")).toBeVisible();
  await row("readme.txt")
    .getByRole("button", { name: "编辑", exact: true })
    .click();
  await dialog().getByLabel("文件文本内容").fill("第一次编辑\n");
  await dialog().getByRole("button", { name: "保存文件" }).click();
  await expect(dialog()).toHaveCount(0);
  // Simulate another client changing the file while the editor remains open.
  await row("readme.txt")
    .getByRole("button", { name: "编辑", exact: true })
    .click();
  const text = await (
    await page.request.get(
      "/api/sites/" +
        fixture.id +
        "/files/text?path=" +
        encodeURIComponent(folder + "/readme.txt"),
    )
  ).json();
  const changed = await page.request.post(
    "/api/sites/" + fixture.id + "/files/action",
    {
      headers: { "X-CSRF-Token": csrf, Origin: "http://127.0.0.1:19100" },
      data: {
        action: "save",
        path: folder + "/readme.txt",
        expected_sha256: text.sha256,
        content: "另一个客户端已修改\n",
      },
    },
  );
  expect(changed.ok()).toBeTruthy();
  await dialog().getByLabel("文件文本内容").fill("过期编辑不能覆盖\n");
  await dialog().getByRole("button", { name: "保存文件" }).click();
  await expect(dialog()).toContainText("文件已发生变化");
  await dialog().getByRole("button", { name: "取消", exact: true }).click();
  await page.getByRole("button", { name: "放弃编辑", exact: true }).click();
  await page.getByLabel("选择上传文件").setInputFiles({
    name: "uploaded.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("上传与下载校验\n"),
  });
  await expect(row("uploaded.txt")).toBeVisible();
  const downloadEvent = page.waitForEvent("download");
  await row("uploaded.txt")
    .getByRole("link", { name: "下载", exact: true })
    .click();
  const download = await downloadEvent;
  expect(download.suggestedFilename()).toBe("uploaded.txt");
  expect(fs.readFileSync((await download.path())!, "utf8")).toBe(
    "上传与下载校验\n",
  );
  await more("readme.txt", "重命名");
  await dialog()
    .getByLabel("文件目标路径")
    .fill(folder + "/renamed.txt");
  await dialog().getByRole("button", { name: "确认操作" }).click();
  await expect(row("renamed.txt")).toBeVisible();
  await more("renamed.txt", "修改权限");
  await dialog().getByLabel("八进制权限").fill("0600");
  await dialog().getByRole("button", { name: "确认操作" }).click();
  await expect(row("renamed.txt").locator(".file-mode")).toHaveText("0600");
  await page.getByRole("button", { name: "网站根目录", exact: true }).click();
  await page.getByLabel("搜索当前目录", { exact: true }).fill(folder);
  await page.getByRole("button", { name: "搜索", exact: true }).click();
  await more(folder, "压缩为 ZIP");
  await expect(dialog().getByLabel("文件目标路径")).toHaveValue(
    "." + folder + ".zip",
  );
  await dialog().getByRole("button", { name: "确认操作" }).click();
  await expect(row("." + folder + ".zip")).toBeVisible();
  await more("." + folder + ".zip", "解压到新目录");
  await dialog()
    .getByLabel("文件目标路径")
    .fill(folder + "-unpacked");
  await dialog().getByRole("button", { name: "确认操作" }).click();
  await expect(row(folder + "-unpacked")).toBeVisible();
  await row(folder).getByRole("button", { name: "打开", exact: true }).click();
  await page.evaluate(() => scrollTo(0, 0));
  await expect(page.locator(".el-message")).toHaveCount(0);
  await page.screenshot({
    path: path.resolve("../docs/screenshots/files-desktop.png"),
    animations: "disabled",
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.evaluate(() => scrollTo(0, 0));
  await expect(
    row("renamed.txt").getByRole("button", { name: "编辑", exact: true }),
  ).toBeInViewport();
  await expect(
    row("uploaded.txt").getByRole("link", { name: "下载", exact: true }),
  ).toBeInViewport();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBeTruthy();
  await expect(page.locator(".el-message")).toHaveCount(0);
  await page.screenshot({
    path: path.resolve("../docs/screenshots/files-mobile.png"),
    fullPage: true,
    animations: "disabled",
  });
  await more("uploaded.txt", "移入回收站");
  await page.getByRole("button", { name: "移入回收站", exact: true }).click();
  await expect(row("uploaded.txt")).toHaveCount(0);
  await page.getByRole("button", { name: "回收站", exact: true }).click();
  const item = page
    .locator(".trash-row")
    .filter({ hasText: folder + "/uploaded.txt" });
  await item.getByRole("button", { name: "恢复", exact: true }).click();
  await page.getByRole("button", { name: "恢复", exact: true }).last().click();
  await expect(item).toHaveCount(0);
  await expect(page.locator(".el-overlay.is-message-box")).toHaveCount(0);
  const trashDialog = page.getByRole("dialog", {
    name: "回收站与编辑副本",
    exact: true,
  });
  await trashDialog.locator(".el-dialog__headerbtn").click();
  await expect(trashDialog).not.toBeVisible();
  await expect(row("uploaded.txt")).toBeVisible();
  expect(errors).toEqual([]);
  await page.setViewportSize({ width: 1440, height: 1080 });
  await page.getByRole("button", { name: "退出登录" }).click();
  await expect(page.getByRole("button", { name: "进入工作台" })).toBeVisible();
});
