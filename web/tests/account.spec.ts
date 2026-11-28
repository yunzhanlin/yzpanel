import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
const dev = "/Volumes/MacSSD/MacData/PanelDev";
const access = JSON.parse(
  fs.readFileSync(dev + "/private/access.json", "utf8"),
);
function otp(secret: string) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret]
    .map((c) => alphabet.indexOf(c).toString(2).padStart(5, "0"))
    .join("");
  const key = Buffer.from(
    (bits.match(/.{8}/g) || []).map((v) => parseInt(v, 2)),
  );
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const digest = crypto.createHmac("sha1", key).update(counter).digest();
  return String(
    (digest.readUInt32BE(digest[19]! & 15) & 0x7fffffff) % 1000000,
  ).padStart(6, "0");
}
test("账户双重验证、恢复码下载、登录、手机密码修改和关闭", async ({ page }) => {
  test.setTimeout(180000);
  page.setDefaultTimeout(20000);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  let changed = false,
    restored = false;
  const dialog = () => page.getByRole("dialog").filter({ visible: true });
  async function enter(password: string, code = "") {
    await page.getByLabel("用户名", { exact: true }).fill(access.username);
    await page.getByLabel("密码", { exact: true }).fill(password);
    await page
      .getByLabel("动态码或恢复码（已开启双重验证时填写）", { exact: true })
      .fill(code);
    await page.getByRole("button", { name: "进入工作台" }).click();
  }
  async function account() {
    await page
      .locator("nav")
      .getByRole("button", { name: "账户安全", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "账户安全", exact: true }),
    ).toBeVisible();
    await expect(page.locator(".account-card")).toBeVisible();
  }
  async function submit() {
    await dialog()
      .getByRole("button", { name: "确认修改", exact: true })
      .click();
    await expect(dialog()).toHaveCount(0);
  }
  async function saveCodes() {
    const content = await dialog()
      .getByLabel("一次性恢复码", { exact: true })
      .innerText();
    const codes = content.trim().split("\n");
    expect(codes.length).toBe(10);
    const waiting = page.waitForEvent("download");
    await dialog()
      .getByRole("button", { name: "下载恢复码", exact: true })
      .click();
    const download = await waiting;
    const file = await download.path();
    expect(
      !!file && fs.readFileSync(file!, "utf8").includes(codes[0]!),
    ).toBeTruthy();
    await download.delete();
    await dialog()
      .locator("label.el-checkbox")
      .filter({ hasText: "我已将恢复码保存在安全位置" })
      .click();
    await dialog().getByRole("button", { name: "完成", exact: true }).click();
    await expect(dialog()).toHaveCount(0);
    return codes;
  }
  try {
    await page.goto("/");
    await enter(access.password);
    await expect(
      page.getByRole("heading", { name: "服务器总览" }),
    ).toBeVisible();
    await account();
    await expect(page.locator(".account-card")).toContainText("未开启");
    const refreshed = page.waitForResponse(
      (r) => r.url().endsWith("/api/account") && r.request().method() === "GET",
    );
    await page
      .locator(".page-heading")
      .getByRole("button", { name: "刷新", exact: true })
      .click();
    expect((await refreshed).status()).toBe(200);
    changed = true;
    await page
      .getByRole("button", { name: "开启双重验证", exact: true })
      .click();
    await dialog()
      .getByLabel("当前密码", { exact: true })
      .fill(access.password);
    await dialog()
      .getByRole("button", { name: "生成设置密钥", exact: true })
      .click();
    const secret = await dialog()
      .getByLabel("验证器设置密钥", { exact: true })
      .innerText();
    expect(secret.length).toBe(32);
    await dialog()
      .getByLabel("验证器动态码", { exact: true })
      .fill(otp(secret));
    await dialog()
      .getByRole("button", { name: "验证并启用", exact: true })
      .click();
    await expect(
      dialog().getByLabel("一次性恢复码", { exact: true }),
    ).toBeVisible();
    await expect(
      dialog().getByRole("button", { name: "完成", exact: true }),
    ).toBeDisabled();
    const codes = await saveCodes();
    await expect(page.locator(".account-card")).toContainText("已开启");
    await page.screenshot({
      animations: "disabled",
      path: path.resolve("../docs/screenshots/account-security-enabled.png"),
    });
    await page.getByRole("button", { name: "退出登录", exact: true }).click();
    await enter(access.password);
    await expect(
      page.locator(".auth-shell, .auth-page, .auth-card").first(),
    ).toContainText("用户名、密码或验证码不正确");
    await enter(access.password, codes[0]);
    await expect(
      page.getByRole("heading", { name: "账户安全", exact: true }),
    ).toBeVisible();
    await account();
    await expect(page.locator(".account-card")).toContainText("剩余 9 个");
    await page.setViewportSize({ width: 390, height: 844 });
    await page
      .getByRole("button", { name: "重新生成恢复码", exact: true })
      .click();
    await dialog()
      .getByLabel("当前密码", { exact: true })
      .fill(access.password);
    await dialog()
      .getByLabel("动态码或恢复码", { exact: true })
      .fill(codes[1]!);
    await dialog()
      .getByRole("button", { name: "确认修改", exact: true })
      .click();
    await expect(
      dialog().getByLabel("一次性恢复码", { exact: true }),
    ).toBeVisible();
    await expect(
      dialog().getByRole("button", { name: "下载恢复码", exact: true }),
    ).toBeInViewport();
    await page.screenshot({
      animations: "disabled",
      mask: [dialog().getByLabel("一次性恢复码", { exact: true })],
      maskColor: "#dcece3",
      path: path.resolve("../docs/screenshots/account-recovery-mobile.png"),
    });
    const replacement = await saveCodes();
    const temporary = "Browser-" + crypto.randomBytes(16).toString("hex");
    await page.getByRole("button", { name: "修改密码", exact: true }).click();
    await dialog()
      .getByLabel("当前密码", { exact: true })
      .fill(access.password);
    await dialog().getByLabel("新密码", { exact: true }).fill(temporary);
    await dialog()
      .getByLabel("再次输入新密码", { exact: true })
      .fill(temporary);
    await dialog()
      .getByLabel("动态码或恢复码", { exact: true })
      .fill(replacement[0]!);
    await submit();
    await page
      .getByRole("button", { name: "关闭双重验证", exact: true })
      .click();
    await dialog().getByLabel("当前密码", { exact: true }).fill(temporary);
    await dialog()
      .getByLabel("动态码或恢复码", { exact: true })
      .fill(replacement[1]!);
    await submit();
    await expect(page.locator(".account-card")).toContainText("未开启");
    await page.getByRole("button", { name: "修改密码", exact: true }).click();
    await dialog().getByLabel("当前密码", { exact: true }).fill(temporary);
    await dialog().getByLabel("新密码", { exact: true }).fill(access.password);
    await dialog()
      .getByLabel("再次输入新密码", { exact: true })
      .fill(access.password);
    await submit();
    restored = true;
    expect(errors).toEqual([]);
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBeTruthy();
    await page.setViewportSize({ width: 1440, height: 1080 });
    await page.getByRole("button", { name: "退出登录", exact: true }).click();
  } finally {
    if (changed && !restored)
      execFileSync(
        dev + "/tools/lima/bin/limactl",
        [
          "shell",
          "--workdir=/workspace",
          "panel-dev",
          "sudo",
          "/opt/panel/bin/panel",
          "--recover-account",
          access.username,
        ],
        {
          input: access.password + "\n",
          env: { ...process.env, LIMA_HOME: dev + "/lima" },
          stdio: ["pipe", "pipe", "pipe"],
          timeout: 30000,
        },
      );
  }
});
