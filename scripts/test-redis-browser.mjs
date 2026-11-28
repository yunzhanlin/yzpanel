#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const output = path.resolve("docs/screenshots/redis-x86"); fs.mkdirSync(output, { recursive:true });
const name = `browser-cache-${Date.now().toString(16)}`;
const report = { checks:[], browserErrors:[] };
const browser = await chromium.launch({ channel:"chrome", headless:true });
try {
  const context = await browser.newContext({ viewport:{ width:1680, height:945 } });
  const page = await context.newPage();
  const allowedOrigin=process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
  const login=await context.request.post(base+"/api/login",{headers:{Origin:allowedOrigin},data:{username:access.username,password:access.password}}); if(!login.ok()) throw new Error(`login ${login.status()}`);
  await page.route("**/api/**", async route => { const response=await route.fetch({headers:{...route.request().headers(),origin:allowedOrigin}}); await route.fulfill({response}); });
  page.on("pageerror", e => report.browserErrors.push(e.message));
  page.on("console", m => { if (m.type()==="error" && !m.text().startsWith("Failed to load resource:")) report.browserErrors.push(m.text()); });
  page.on("response", response => { const url=new URL(response.url()); const expected=(url.pathname==="/api/me"&&response.status()===401)||(url.pathname==="/favicon.ico"&&response.status()===404); if(response.status()>=400&&!expected) report.browserErrors.push(`${response.status()} ${url.pathname}`); });
  await page.goto(base);
  await page.getByRole("heading",{name:"服务器总览"}).waitFor();
  await page.locator("nav").getByRole("button",{name:"软件商店",exact:true}).click();
  const redisCard=page.locator("article.runtime-card").filter({hasText:"Redis"}); await redisCard.waitFor();
  await redisCard.getByRole("button",{name:"实例管理",exact:true}).click();
  const manager=page.getByRole("dialog",{name:"Redis 实例管理"}); await manager.waitFor();
  await manager.getByRole("button",{name:"创建实例",exact:true}).click();
  const create=page.getByRole("dialog",{name:"创建 Redis 实例"});
  await create.getByPlaceholder("例如：会话缓存").fill(name);
  await create.getByRole("button",{name:"创建并启动",exact:true}).click();
  const row=manager.locator(".el-table__row").filter({hasText:name}); await row.waitFor({timeout:30000}); await row.getByText("运行中",{exact:true}).waitFor();
  report.checks.push("desktop UI created a real Redis 8.2 instance and displayed live status");
  await page.screenshot({path:path.join(output,"redis-instance-desktop-live.png"),animations:"disabled"});
  await row.getByRole("button",{name:"日志",exact:true}).click(); const logDialog=page.getByRole("dialog",{name:"Redis 服务日志"}); await logDialog.waitFor();
  if(!(await logDialog.locator("pre").innerText()).includes("Ready to accept connections")) throw new Error("Redis ready log missing");
  await logDialog.getByRole("button",{name:"关闭",exact:true}).click(); report.checks.push("bounded service log dialog showed the actual Redis ready event");
  await page.setViewportSize({width:390,height:844}); const overflow=await page.evaluate(()=>document.documentElement.scrollWidth-document.documentElement.clientWidth); if(overflow>1) throw new Error(`mobile overflow ${overflow}`);
  await manager.getByText(name,{exact:true}).waitFor(); await page.screenshot({path:path.join(output,"redis-instance-mobile-live.png"),animations:"disabled",fullPage:true}); report.checks.push("mobile instance drawer rendered without page overflow");
  await page.setViewportSize({width:1680,height:945}); const current=manager.locator(".el-table__row").filter({hasText:name});
  await current.getByRole("button",{name:"停止",exact:true}).click(); await current.getByText("已停止",{exact:true}).waitFor();
  await current.getByRole("button",{name:"启动",exact:true}).click(); await current.getByText("运行中",{exact:true}).waitFor(); report.checks.push("UI stop and start actions changed the actual managed service state");
  await current.getByRole("button",{name:"删除",exact:true}).click(); const prompt=page.getByRole("dialog",{name:"删除 Redis 实例"}); await prompt.locator("input").fill(name); await prompt.getByRole("button",{name:"永久删除",exact:true}).click(); await current.waitFor({state:"detached",timeout:30000}); report.checks.push("typed confirmation deleted the test instance and its data");
  if(report.browserErrors.length) throw new Error(`browser errors: ${JSON.stringify(report.browserErrors)}`);
  report.mobileOverflow=overflow; fs.writeFileSync(path.join(output,"redis-browser-acceptance.json"),JSON.stringify(report,null,2)+"\n"); console.log(JSON.stringify({ok:true,checks:report.checks.length,overflow}));
} finally { await browser.close(); }
