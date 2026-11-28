#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page;
let stage = "login";
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const headers = { Origin: origin };
  const login = await context.request.post(base + "/api/login", { headers, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  const [sites, certs] = await Promise.all([
    context.request.get(base + "/api/sites", { headers }).then(response => response.json()),
    context.request.get(base + "/api/certificates", { headers }).then(response => response.json()),
  ]);
  const site = sites.find(item => item.status === "running" && item.settings?.tls?.certificate_id && certs.some(cert => cert.id === item.settings.tls.certificate_id && cert.status === "valid"));
  if (!site) throw new Error("no running site with valid certificate fixture");
  const cert = certs.find(item => item.id === site.settings.tls.certificate_id);
  page = await context.newPage();
  stage = "open sites";
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) }));
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "网站", exact: true }).click();
  stage = "open batch dialog";
  await page.getByRole("button", { name: "批量部署 SSL" }).click();
  const dialog = page.getByRole("dialog", { name: "批量部署 SSL" });
  stage = "select certificate";
  await dialog.locator(".el-select").first().click();
  await page.getByRole("option", { name: new RegExp(cert.name) }).click();
  stage = "select site";
  await dialog.locator(".batch-ssl-site", { hasText: site.domain }).locator(".el-checkbox").click();
  stage = "preview";
  await dialog.getByRole("button", { name: "预览配置" }).click();
  await dialog.getByText("验证通过").waitFor();
  stage = "submit";
  const submitResponse = page.waitForResponse(response => response.request().method() === "POST" && response.url().endsWith(`/api/sites/${site.id}/settings`));
  await dialog.getByRole("button", { name: /提交 1 个任务/ }).click();
  const submitted = await submitResponse;
  if (submitted.status() !== 202) throw new Error(`submit ${submitted.status()}`);
  const { job_id } = await submitted.json();
  if (!job_id) throw new Error("job id missing");
  let state = "";
  for (let attempt = 0; attempt < 30; attempt++) {
    const response = await context.request.get(base + `/api/jobs/${job_id}`, { headers });
    if (!response.ok()) throw new Error(`job status ${response.status()}`);
    const job = await response.json();
    state = job.state;
    if (state === "succeeded" || state === "failed") break;
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  if (state !== "succeeded") throw new Error(`job ended ${state}`);
  const currentResponse = await context.request.get(base + `/api/sites/${site.id}/settings`, { headers });
  const current = await currentResponse.json();
  if (!currentResponse.ok() || current.settings?.tls?.certificate_id !== cert.id) throw new Error("certificate binding not saved");
  if (errors.length) throw new Error(errors.join("; "));
  console.log(JSON.stringify({ ok: true, site: site.domain, preview: true, queued: true, job: state, binding: true }));
} catch (error) {
  console.error(`batch SSL check failed at ${stage}: ` + String(error).split("\n")[0]);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
