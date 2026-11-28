#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const fixtureEmail = "panel-acceptance@example.invalid";
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page, context, originalEmail = "", changed = false;
let stage = "login";
try {
  context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const headers = { Origin: origin };
  const login = await context.request.post(base + "/api/login", { headers, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  const session = await login.json();
  const accountResponse = await context.request.get(base + "/api/account", { headers });
  const account = await accountResponse.json();
  if (!accountResponse.ok() || account.totp_enabled) throw new Error("account fixture unavailable");
  originalEmail = account.email || "";
  const invalid = await context.request.post(base + "/api/account/profile", { headers: { ...headers, "X-CSRF-Token": session.csrf }, data: { password: access.password, email: "bad-email" } });
  if (invalid.status() !== 400) throw new Error("invalid email accepted");

  page = await context.newPage();
  stage = "open settings";
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "面板设置", exact: true }).click();
  await page.getByRole("heading", { name: "管理员账户" }).waitFor();
  stage = "edit profile";
  await page.getByRole("textbox", { name: "管理员邮箱" }).fill(fixtureEmail);
  await page.getByRole("textbox", { name: "基本设置当前密码" }).fill(access.password);
  const saveButton = page.getByRole("button", { name: "更新账户信息" });
  if (await saveButton.isDisabled()) throw new Error("save button disabled after valid profile input");
  await saveButton.click();
  stage = "wait profile save";
  await page.getByText(fixtureEmail, { exact: true }).first().waitFor();
  const savedResponse = await context.request.get(base + "/api/account", { headers });
  const saved = await savedResponse.json();
  if (!savedResponse.ok() || saved.email !== fixtureEmail) throw new Error("email not persisted");
  changed = true;
  if (errors.length) throw new Error(errors.join("; "));
  console.log(JSON.stringify({ ok: true, invalidRejected: true, browserSave: true, persisted: true }));
} catch (error) {
  console.error(`account profile check failed at ${stage}: ` + String(error).split("\n")[0]);
  process.exitCode = 1;
} finally {
  if (context && (changed || originalEmail !== fixtureEmail)) {
    try {
      const sessionResponse = await context.request.get(base + "/api/me", { headers: { Origin: origin } });
      if (!sessionResponse.ok()) throw new Error("session unavailable");
      const session = await sessionResponse.json();
      const restore = await context.request.post(base + "/api/account/profile", { headers: { Origin: origin, "X-CSRF-Token": session.csrf }, data: { password: access.password, email: originalEmail } });
      if (!restore.ok()) throw new Error("restore rejected");
      const verified = await context.request.get(base + "/api/account", { headers: { Origin: origin } });
      if (!verified.ok() || (await verified.json()).email !== originalEmail) throw new Error("restore did not persist");
    } catch { console.error("account profile cleanup failed"); process.exitCode = 1; }
  }
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
