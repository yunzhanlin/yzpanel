#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const output = path.resolve(process.env.PANEL_COMPOSE_BROWSER_OUTPUT || "docs/screenshots/compose-x86");
fs.mkdirSync(output, { recursive: true });
const suffix = Date.now().toString(16);
const projectName = `browser-app-${suffix}`;
const networkName = `browser-net-${suffix}`;
const volumeName = `browser-vol-${suffix}`;
const report = { checks: [], browserErrors: [] };
const browser = await chromium.launch({ channel: "chrome", headless: true });

try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const page = await context.newPage();
  page.on("pageerror", (error) => report.browserErrors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error" && !message.text().startsWith("Failed to load resource:")) report.browserErrors.push(message.text());
  });
  page.on("response", (response) => {
    const url = new URL(response.url());
    const expectedBootstrap = url.pathname === "/api/me" && response.status() === 401;
    const expectedIcon = url.pathname === "/favicon.ico" && response.status() === 404;
    if (response.status() >= 400 && !expectedBootstrap && !expectedIcon) report.browserErrors.push(`${response.status()} ${url.pathname}`);
  });

  await page.goto(base);
  await page.getByLabel("用户名", { exact: true }).fill(access.username);
  await page.getByLabel("密码", { exact: true }).fill(access.password);
  await page.getByRole("button", { name: "进入工作台" }).click();
  await page.getByRole("heading", { name: "服务器总览" }).waitFor();
  await page.locator("nav").getByRole("button", { name: "软件商店", exact: true }).click();
  const dockerCard = page.locator("article.runtime-card").filter({ hasText: "Docker" });
  await dockerCard.getByRole("button", { name: "打开管理", exact: true }).click();
  const manager = page.getByRole("dialog", { name: "Docker 管理" });
  await manager.waitFor();
  await manager.getByRole("tab", { name: "Compose 项目", exact: true }).click();
  await manager.getByRole("button", { name: "创建项目", exact: true }).click();
  const create = page.getByRole("dialog", { name: "创建 Compose 项目" });
  await create.getByPlaceholder("例如 company-web").fill(projectName);
  await create.getByPlaceholder("例如 18080").fill("18140");
  await create.getByRole("button", { name: "创建并启动", exact: true }).click();
  const project = manager.locator(`[data-compose-project="${projectName}"]`);
  await project.waitFor({ timeout: 10 * 60 * 1000 });
  await project.getByText("运行中", { exact: true }).waitFor();
  await project.getByRole("button", { name: "日志", exact: true }).click();
  const logs = page.getByRole("dialog", { name: `${projectName} · 最近日志` });
  await logs.waitFor();
  if (!(await logs.locator("pre").innerText()).trim()) throw new Error("Compose template log is empty");
  await logs.getByRole("button", { name: "关闭", exact: true }).click();
  report.checks.push("desktop UI created and started the versioned Nginx application template with live logs");
  await page.screenshot({ path: path.join(output, "compose-project-desktop-live.png"), animations: "disabled" });

  await manager.getByRole("tab", { name: "网络", exact: true }).click();
  await manager.getByRole("button", { name: "创建网络", exact: true }).click();
  const networkDialog = page.getByRole("dialog", { name: "创建 Docker 网络" });
  await networkDialog.getByPlaceholder("例如 app-network").fill(networkName);
  await networkDialog.getByText("内部网络（禁止外部访问）", { exact: true }).click();
  await networkDialog.getByRole("button", { name: "创建", exact: true }).click();
  const network = manager.locator(`[data-docker-network="${networkName}"]`);
  await network.waitFor({ timeout: 30000 });
  await network.getByText("内部网络", { exact: true }).waitFor();
  report.checks.push("desktop UI created a labelled internal bridge network");

  await manager.getByRole("tab", { name: "卷", exact: true }).click();
  await manager.getByRole("button", { name: "创建卷", exact: true }).click();
  const volumePrompt = page.getByRole("dialog", { name: "创建 Docker 卷" });
  await volumePrompt.locator("input").fill(volumeName);
  await volumePrompt.getByRole("button", { name: "创建", exact: true }).click();
  const volume = manager.locator(`[data-docker-volume="${volumeName}"]`);
  await volume.waitFor({ timeout: 30000 });
  report.checks.push("desktop UI created a labelled local Docker volume");
  await page.screenshot({ path: path.join(output, "docker-resources-desktop-live.png"), animations: "disabled" });

  await manager.getByRole("tab", { name: "Compose 项目", exact: true }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1) throw new Error(`mobile horizontal overflow: ${overflow}px`);
  report.mobileOverflow = overflow;
  await manager.locator(`[data-compose-project="${projectName}"]`).waitFor();
  await page.screenshot({ path: path.join(output, "compose-mobile-live.png"), animations: "disabled", fullPage: true });
  report.checks.push("mobile Compose project layout rendered with no page overflow");

  await page.setViewportSize({ width: 1680, height: 945 });
  const desktopProject = manager.locator(`[data-compose-project="${projectName}"]`);
  await desktopProject.getByRole("button", { name: "删除", exact: true }).click();
  const deleteProject = page.getByRole("dialog", { name: "删除 Compose 项目" });
  await deleteProject.locator("input").fill(projectName);
  await deleteProject.getByRole("button", { name: "删除项目", exact: true }).click();
  await desktopProject.waitFor({ state: "detached", timeout: 2 * 60 * 1000 });

  await manager.getByRole("tab", { name: "网络", exact: true }).click();
  await network.getByRole("button", { name: "删除", exact: true }).click();
  const deleteNetwork = page.getByRole("dialog", { name: "删除 Docker 网络" });
  await deleteNetwork.locator("input").fill(networkName);
  await deleteNetwork.getByRole("button", { name: "永久删除", exact: true }).click();
  await network.waitFor({ state: "detached", timeout: 30000 });

  await manager.getByRole("tab", { name: "卷", exact: true }).click();
  await volume.getByRole("button", { name: "删除", exact: true }).click();
  const deleteVolume = page.getByRole("dialog", { name: "删除 Docker 卷" });
  await deleteVolume.locator("input").fill(volumeName);
  await deleteVolume.getByRole("button", { name: "永久删除", exact: true }).click();
  await volume.waitFor({ state: "detached", timeout: 30000 });

  await manager.getByRole("tab", { name: "镜像", exact: true }).click();
  const image = manager.locator("[data-docker-image]").filter({ hasText: "nginx:1.28.0-alpine" });
  await image.getByRole("button", { name: "删除", exact: true }).click();
  const imageId = (await image.getAttribute("data-docker-image")) || "";
  const deleteImage = page.getByRole("dialog", { name: "删除镜像" });
  await deleteImage.locator("input").fill(imageId);
  await deleteImage.getByRole("button", { name: "永久删除", exact: true }).click();
  await image.waitFor({ state: "detached", timeout: 30000 });
  report.checks.push("typed confirmation dialogs removed the project, managed network, volume and image");

  if (report.browserErrors.length) throw new Error(`browser errors: ${JSON.stringify(report.browserErrors)}`);
  fs.writeFileSync(path.join(output, "compose-browser-acceptance.json"), JSON.stringify(report, null, 2) + "\n");
  console.log(JSON.stringify({ ok: true, checks: report.checks.length, overflow }));
} finally {
  await browser.close();
}
