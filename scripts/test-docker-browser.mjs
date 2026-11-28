#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(
  fs.readFileSync(
    process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json",
    "utf8",
  ),
);
const output = path.resolve(process.env.PANEL_DOCKER_BROWSER_OUTPUT || "docs/screenshots/docker-x86");
fs.mkdirSync(output, { recursive: true });
const report = { checks: [], browserErrors: [] };
const browser = await chromium.launch({ channel: "chrome", headless: true });
const name = `panel-browser-${Date.now().toString(16)}`;
let containerId = "";
let imageId = "";

try {
  const context = await browser.newContext({
    viewport: { width: 1680, height: 945 },
    extraHTTPHeaders: { Origin: origin },
  });
  const page = await context.newPage();
  page.on("pageerror", (error) => report.browserErrors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error" && !message.text().startsWith("Failed to load resource:"))
      report.browserErrors.push(message.text());
  });
  page.on("response", (response) => {
    const url = new URL(response.url());
    const expectedBootstrap = url.pathname === "/api/me" && response.status() === 401;
    const expectedIcon = url.pathname === "/favicon.ico" && response.status() === 404;
    if (response.status() >= 400 && !expectedBootstrap && !expectedIcon)
      report.browserErrors.push(`${response.status()} ${url.pathname}`);
  });

  await page.goto(base);
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "软件商店", exact: true }).click();
  await page.getByRole("heading", { name: "软件商店", exact: true, level: 1 }).waitFor();
  const dockerCard = page.locator("article.runtime-card").filter({ hasText: "Docker" });
  await dockerCard.getByRole("button", { name: "打开管理", exact: true }).click();
  let manager = page.getByRole("dialog", { name: "Docker 管理" });
  await manager.waitFor();
  await manager.getByRole("tab", { name: "镜像", exact: true }).click();
  await manager.getByRole("button", { name: "拉取镜像", exact: true }).click();
  const pull = page.getByRole("dialog", { name: "拉取镜像" });
  await pull.locator("input").fill("alpine:3.22");
  await pull.getByRole("button", { name: "开始拉取", exact: true }).click();
  const imageRow = manager.locator("[data-docker-image]").filter({ hasText: "alpine:3.22" });
  await imageRow.waitFor({ timeout: 10 * 60 * 1000 });
  imageId = (await imageRow.getAttribute("data-docker-image")) || "";
  if (!/^[a-f0-9]{12}$/.test(imageId)) throw new Error("invalid rendered Docker image ID");
  report.checks.push("desktop software store opened Docker manager and pulled a real image");
  await page.screenshot({ path: path.join(output, "docker-images-desktop-live.png"), animations: "disabled" });

  await manager.getByRole("tab", { name: "容器", exact: true }).click();
  await manager.getByRole("button", { name: "创建容器", exact: true }).click();
  const create = page.getByRole("dialog", { name: "创建容器" });
  await create.waitFor();
  await create.getByPlaceholder("例如 web-demo").fill(name);
  await create.getByPlaceholder("例如 18080").fill("18119");
  await create.getByPlaceholder("例如 80").fill("8080");
  await create.getByPlaceholder("例如 sleep 3600").fill("while true; do echo PANEL_BROWSER_OK; sleep 2; done");
  await create.locator("textarea").fill("PANEL_BROWSER=true");
  await create.getByRole("button", { name: "创建并启动", exact: true }).click();
  const containerRow = manager.locator(`[data-docker-container="${name}"]`);
  await containerRow.waitFor({ timeout: 3 * 60 * 1000 });
  containerId = (await containerRow.locator("small").first().textContent())?.trim() || "";
  if (!/^[a-f0-9]{12}$/.test(containerId)) throw new Error("invalid rendered Docker container ID");
  await containerRow.getByRole("button", { name: "日志", exact: true }).click();
  const logs = page.getByRole("dialog", { name: `${name} · 最近日志` });
  await logs.waitFor();
  await logs.getByText("PANEL_BROWSER_OK", { exact: false }).waitFor();
  await logs.getByRole("button", { name: "关闭", exact: true }).click();
  report.checks.push("desktop UI created a loopback-bound container and displayed its live logs");
  await page.screenshot({ path: path.join(output, "docker-containers-desktop-live.png"), animations: "disabled" });

  await page.setViewportSize({ width: 390, height: 844 });
  manager = page.getByRole("dialog", { name: "Docker 管理" });
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  if (overflow > 1) throw new Error(`mobile horizontal overflow: ${overflow}px`);
  report.mobileOverflow = overflow;
  await manager.locator(`[data-docker-container="${name}"]`).waitFor();
  await page.screenshot({ path: path.join(output, "docker-mobile-live.png"), animations: "disabled", fullPage: true });
  report.checks.push("mobile Docker manager rendered the live container with no page overflow");

  await page.setViewportSize({ width: 1680, height: 945 });
  const desktopRow = manager.locator(`[data-docker-container="${name}"]`);
  await desktopRow.getByRole("button", { name: "停止", exact: true }).click();
  await desktopRow.getByRole("button", { name: "启动", exact: true }).waitFor({ timeout: 30000 });
  await desktopRow.getByRole("button", { name: "删除", exact: true }).click();
  const deleteContainer = page.getByRole("dialog", { name: "删除容器" });
  await deleteContainer.locator("input").fill(containerId);
  await deleteContainer.getByRole("button", { name: "永久删除", exact: true }).click();
  await desktopRow.waitFor({ state: "detached", timeout: 30000 });
  containerId = "";

  await manager.getByRole("tab", { name: "镜像", exact: true }).click();
  const desktopImage = manager.locator(`[data-docker-image="${imageId}"]`);
  await desktopImage.getByRole("button", { name: "删除", exact: true }).click();
  const deleteImage = page.getByRole("dialog", { name: "删除镜像" });
  await deleteImage.locator("input").fill(imageId);
  await deleteImage.getByRole("button", { name: "永久删除", exact: true }).click();
  await desktopImage.waitFor({ state: "detached", timeout: 30000 });
  imageId = "";
  report.checks.push("typed-ID dialogs removed the stopped container and unreferenced image from the UI");
  if (report.browserErrors.length) throw new Error(`browser errors: ${JSON.stringify(report.browserErrors)}`);
  fs.writeFileSync(path.join(output, "docker-browser-acceptance.json"), JSON.stringify(report, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, checks: report.checks.length, overflow }));
} finally {
  await browser.close();
}
