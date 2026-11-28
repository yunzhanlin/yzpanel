#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const browser = await chromium.launch({ channel: "chrome", headless: true });
let page;
try {
  const context = await browser.newContext({ viewport: { width: 1680, height: 945 } });
  const login = await context.request.post(base + "/api/login", { headers: { Origin: origin }, data: { username: access.username, password: access.password } });
  if (!login.ok()) throw new Error(`login ${login.status()}`);
  const [siteResponse, certResponse] = await Promise.all([
    context.request.get(base + "/api/sites", { headers: { Origin: origin } }),
    context.request.get(base + "/api/certificates", { headers: { Origin: origin } }),
  ]);
  if (!siteResponse.ok() || !certResponse.ok()) throw new Error("could not read site or certificate list");
  const rawSites = await siteResponse.json();
  const siteFixture = structuredClone(rawSites);
  const sites = Array.isArray(siteFixture) ? siteFixture : siteFixture.sites;
  if (!sites || sites.length < 7) throw new Error("need seven real site records");
  const certFixture = await certResponse.json();
  if (!Array.isArray(certFixture)) throw new Error("certificate response is not a list");
  const cases = [
    { status: "valid", label: "已部署", offset: 365 },
    { status: "expiring", label: "即将到期", offset: 5 },
    { status: "expired", label: "已过期", offset: -2 },
    { status: "not_yet_valid", label: "未生效", offset: 365 },
    { status: "missing", label: "需核对", offset: 0 },
    { status: "none", label: "未部署", offset: 0 },
    { status: "unknown", label: "需核对", offset: 365 },
  ];
  const fakeCerts = [];
  for (let i = 0; i < cases.length; i++) {
    const id = `${i + 1}`.repeat(32);
    sites[i].settings = { ...sites[i].settings, tls: cases[i].status === "none" ? undefined : { certificate_id: id } };
    if (cases[i].status !== "none" && cases[i].status !== "missing")
      fakeCerts.push({ id, name: `状态样本 ${i + 1}`, domains: [sites[i].domain], issuer: "本地验收", references: 1, status: cases[i].status, not_after: new Date(Date.now() + cases[i].offset * 86400000).toISOString() });
  }
  certFixture.unshift(...fakeCerts);
  page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/api/**", async route => {
    const url = route.request().url();
    if (url.endsWith("/api/sites") && route.request().method() === "GET") await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(siteFixture) });
    else if (url.endsWith("/api/certificates") && route.request().method() === "GET") await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(certFixture) });
    else await route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), origin } }) });
  });
  await page.goto(base);
  await page.locator("nav").getByRole("button", { name: "网站", exact: true }).click();
  await page.getByRole("heading", { name: "网站管理", exact: true }).first().waitFor();
  for (let i = 0; i < cases.length; i++) {
    const row = page.locator(".site-table tbody tr").filter({ has: page.getByRole("link", { name: sites[i].domain, exact: true }) });
    await row.waitFor();
    const status = await row.locator("td").nth(5).innerText();
    if (!status.includes(cases[i].label)) throw new Error(`${cases[i].status} shown as ${status}`);
  }
  await page.locator("nav").getByRole("button", { name: "安全", exact: true }).click();
  const card = page.locator(".security-summary .summary-card").nth(2);
  await page.waitForFunction(expected => document.querySelectorAll(".security-summary .summary-card")[2]?.querySelector("strong")?.textContent?.trim() === String(expected), certFixture.length);
  const cardText = await card.innerText();
  const attention = certFixture.filter(cert => cert.status !== "valid").length;
  if (!cardText.includes(`${certFixture.length}`) || !cardText.includes(`${attention} 张需要处理`)) throw new Error("security certificate total or attention count wrong");
  const certRows = page.locator(".dashboard-card").filter({ has: page.getByRole("heading", { name: "SSL 证书部署状态" }) }).locator("tbody tr");
  const actualLabels = await certRows.allInnerTexts();
  for (const label of ["正常", "即将到期", "已过期", "未生效"])
    if (!actualLabels.some(row => row.includes(label))) throw new Error(`security certificate list missing ${label}`);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 1 || errors.length) throw new Error(`overflow ${overflow}; browser errors ${errors.length}`);
  console.log(JSON.stringify({ ok: true, valid: true, expiring: true, expired: true, notYetValid: true, missingCertificate: true, noTLS: true, unknownCertificate: true, securityTotalAndAttention: true, noServerMutation: true, browserErrors: 0, overflow }));
} catch (error) {
  console.error(`site SSL status failed: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  await page?.unrouteAll({ behavior: "ignoreErrors" });
  await browser.close();
}
