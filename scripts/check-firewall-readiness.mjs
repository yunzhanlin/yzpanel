#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import { randomUUID } from "node:crypto";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page;
let stage = "login";
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  const { csrf } = await login.json();
  const api = async (path, method = "GET", data) => {
    const response = await context.request.fetch(base + "/api" + path, { method, headers: { Origin: origin, "X-CSRF-Token": csrf, "Idempotency-Key": randomUUID() }, data });
    if (!response.ok()) throw new Error(`${path} ${response.status()}`);
    return response.json();
  };
  stage = "read current firewall and SSH";
  const before = await api("/security/firewall");
  const ssh = await api("/security/ssh");
  if (!ssh.ports?.length) throw new Error("SSH actual port unavailable");
  const candidate = { ...before.config, enabled: true, default_action: "drop", rules: [] };
  const preview = await api("/security/firewall/preview", "POST", candidate);
  if (!preview.config.includes("policy drop")) throw new Error("default deny preview missing");
  const fixed = preview.config.match(/tcp dport \{ ([0-9, ]+) \} accept comment "panel fixed access ports"/);
  if (!fixed) throw new Error("fixed access rule missing");
  const ports = fixed[1].split(",").map(value => Number(value.trim()));
  for (const port of ssh.ports) if (!ports.includes(port)) throw new Error(`SSH port ${port} missing from preview`);
  const errors = [];
  stage = "open browser security page";
  page = await context.newPage();
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "安全", exact: true }).click();
  const summary = page.locator(".security-summary");
  await summary.getByText("风险端口").waitFor();
  const risk = await summary.locator("article").nth(1).innerText();
  if (!risk.includes("允许模式，不能仅凭规则判断") || !risk.includes("—")) throw new Error("allow-mode risk shown as known zero");
  const rows = await page.locator(".firewall-card tbody").innerText();
  if (!rows.includes("本机回环") || rows.includes("19443")) throw new Error("loopback management entry presented as public port");
  stage = "open rule editor";
  await page.locator(".firewall-card").getByRole("button", { name: /编辑配置/ }).click();
  const editor = page.getByRole("dialog", { name: "防火墙规则配置" });
  stage = "change unsaved draft";
  await editor.locator(".security-heading .el-switch").click();
  if (!(await summary.locator("article").first().innerText()).includes("允许模式")) throw new Error("unsaved draft changed dashboard");
  stage = "cancel editor";
  await editor.getByRole("button", { name: "取消" }).click();
  stage = "reopen editor";
  await page.locator(".firewall-card").getByRole("button", { name: /编辑配置/ }).click();
  const reopenedSwitch = page.getByRole("dialog", { name: "防火墙规则配置" }).locator(".security-heading .el-switch");
  const reopenedClass = await reopenedSwitch.getAttribute("class");
  if (reopenedClass?.includes("is-checked")) throw new Error("cancelled draft persisted in editor");
  const after = await api("/security/firewall");
  if (JSON.stringify(after.config) !== JSON.stringify(before.config) || after.status.pending) throw new Error("preview or cancelled editor modified live firewall");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (errors.length || overflow > 1) throw new Error(`browser errors ${errors.length}; overflow ${overflow}`);
  console.log(JSON.stringify({ ok: true, actualSSHPortsPreserved: ssh.ports.length, allowModeUnknown: true, cancelledDraftDiscarded: true, liveConfigUnchanged: true, browserErrors: 0, overflow }));
} catch (error) {
  console.error(`firewall readiness check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
