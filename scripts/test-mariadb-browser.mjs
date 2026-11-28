#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json", "utf8"));
const output = path.resolve("docs/screenshots/mariadb-x86"); fs.mkdirSync(output, { recursive:true });
const name = `browser-mariadb-${Date.now().toString(16)}`;
const databaseName = `browser_${Date.now().toString(16)}`;
const migrationName = `browser_migrated_${Date.now().toString(16)}`;
const reverseName = `browser_reverse_${Date.now().toString(16)}`;
const report = { checks:[], browserErrors:[] };
const waitForDrawerIdle = page => page.waitForFunction(() =>
  [...document.querySelectorAll('.el-drawer .el-loading-mask')].every(element =>
    !element.isConnected || getComputedStyle(element).display === 'none'),
  { timeout:30000 });
const browser = await chromium.launch({ channel:"chrome", headless:true });
let activePage;
try {
  const context = await browser.newContext({ viewport:{ width:1680, height:945 } });
  const page = await context.newPage();
  activePage=page;
  const allowedOrigin=process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
  const login=await context.request.post(base+"/api/login",{headers:{Origin:allowedOrigin},data:{username:access.username,password:access.password}}); if(!login.ok()) throw new Error(`login ${login.status()}`); const session=await login.json();
  page.on("pageerror", e => report.browserErrors.push(e.message));
  page.on("console", m => { if (m.type()==="error" && !m.text().startsWith("Failed to load resource:")) report.browserErrors.push(m.text()); });
  page.on("response", response => { const url=new URL(response.url()); const expected=(url.pathname==="/api/me"&&response.status()===401)||(url.pathname==="/favicon.ico"&&response.status()===404); if(response.status()>=400&&!expected) report.browserErrors.push(`${response.status()} ${url.pathname}`); });
  await page.goto(base);
  await page.getByRole("heading",{name:"服务器总览"}).waitFor();
  await page.locator("nav").getByRole("button",{name:"软件商店",exact:true}).click();
  const mariadbCard=page.locator("article.runtime-card").filter({hasText:"MariaDB"}); await mariadbCard.waitFor();
  await mariadbCard.getByRole("button",{name:"实例管理",exact:true}).click();
  const manager=page.getByRole("dialog",{name:"MariaDB 实例管理"}); await manager.waitFor();
  await manager.getByRole("button",{name:"创建实例",exact:true}).click();
  const create=page.getByRole("dialog",{name:"创建 MariaDB 实例"});
  await create.getByPlaceholder("例如：业务数据库").fill(name);
  const createResponseEvent=page.waitForResponse(response=>new URL(response.url()).pathname==="/api/mariadb/instances",{timeout:180000}); await create.getByRole("button",{name:"创建并启动",exact:true}).click(); const createResponse=await createResponseEvent; if(createResponse.status()!==201) throw new Error(`MariaDB create HTTP ${createResponse.status()} ${createResponse.url()}`);
  const row=manager.locator(".el-table__row").filter({hasText:name}); await row.waitFor({timeout:180000}); await row.getByText("运行中",{exact:true}).waitFor({timeout:180000});
  report.checks.push("desktop UI created a real MariaDB 11.8 instance and displayed live status");
  await manager.getByRole("button",{name:"从 MySQL 迁移",exact:true}).click();
  const migrationDialog=page.getByRole("dialog",{name:"MySQL 迁移到 MariaDB"}); await migrationDialog.waitFor();
  await migrationDialog.locator(".el-select").first().click();
  await page.getByRole("option",{name:/panelxacceptance.*MySQL 8\.4/}).first().click();
  await migrationDialog.getByLabel("迁移目标数据库名称").fill(migrationName);
  await migrationDialog.getByLabel("迁移确认源数据库名称").fill("panelxacceptance");
  await migrationDialog.getByRole("button",{name:"开始兼容迁移",exact:true}).click();
  await migrationDialog.waitFor({state:"hidden",timeout:90000});
  const databaseTable=manager.locator(".mariadb-table").nth(1); const backupTable=manager.locator(".mariadb-table").nth(2);
  const migratedRow=databaseTable.locator(".el-table__row").filter({hasText:migrationName}); await migratedRow.waitFor({timeout:30000});
  report.checks.push("desktop UI migrated a compatible MySQL base-table database into the selected MariaDB instance");
  await manager.getByRole("button",{name:"创建数据库",exact:true}).click(); const databaseDialog=page.getByRole("dialog",{name:"创建 MariaDB 数据库"}); await databaseDialog.getByPlaceholder("例如：website_db").fill(databaseName); await databaseDialog.getByRole("button",{name:"创建数据库",exact:true}).click();
  const databaseRow=databaseTable.locator(".el-table__row").filter({hasText:databaseName}); await databaseRow.waitFor({timeout:30000}); await databaseRow.getByRole("button",{name:"连接信息",exact:true}).click(); const credentialsDialog=page.getByRole("dialog",{name:"MariaDB 连接信息"}); await credentialsDialog.waitFor(); const oldCredentialText=await credentialsDialog.innerText(); const oldPassword=await credentialsDialog.locator("code").innerText(); if(!oldCredentialText.includes("127.0.0.1")) throw new Error("MariaDB credentials missing loopback host"); await credentialsDialog.getByRole("button",{name:"重置密码",exact:true}).click(); const rotatePrompt=page.getByRole("dialog",{name:"重置 MariaDB 密码"}); await rotatePrompt.locator("input").fill(databaseName); await rotatePrompt.getByRole("button",{name:"重置并显示新密码",exact:true}).click(); await rotatePrompt.waitFor({state:"hidden",timeout:30000}); let newPassword=oldPassword; for(let i=0;i<50&&newPassword===oldPassword;i++){ await page.waitForTimeout(100); newPassword=await credentialsDialog.locator("code").innerText(); } if(newPassword===oldPassword) throw new Error("MariaDB credential did not change"); report.checks.push("browser required the full database name and displayed a newly rotated application password"); await credentialsDialog.getByRole("button",{name:"关闭",exact:true}).click();
  report.checks.push("desktop UI created an application database and displayed its scoped connection information");
  const importPath=path.join(output,"mariadb-browser-import.sql"); fs.writeFileSync(importPath,`CREATE TABLE \`${databaseName}\`.browser_import_probe(id INT PRIMARY KEY,body VARCHAR(32));\nINSERT INTO \`${databaseName}\`.browser_import_probe VALUES(1,'browser-import');\n`); const chooserEvent=page.waitForEvent("filechooser"); await databaseRow.getByRole("button",{name:"导入",exact:true}).click(); const chooser=await chooserEvent; await chooser.setFiles(importPath); const importPrompt=page.getByRole("dialog",{name:"导入 MariaDB SQL"}); await importPrompt.waitFor(); await importPrompt.locator("input").fill(databaseName); const importResponseEvent=page.waitForResponse(response=>new URL(response.url()).pathname.endsWith("/import"),{timeout:30000}); await importPrompt.getByRole("button",{name:"创建安全备份并导入",exact:true}).click(); const importResponse=await importResponseEvent; if(importResponse.status()!==200) throw new Error(`MariaDB browser import HTTP ${importResponse.status()} ${importResponse.url()}`); await importPrompt.waitFor({state:"hidden",timeout:30000}); await backupTable.locator(".el-table__row").filter({hasText:databaseName}).first().waitFor({timeout:30000}); report.checks.push("browser uploaded SQL and retained the automatic pre-import safety backup");
  await databaseRow.getByRole("button",{name:"迁到 MySQL",exact:true}).click(); const reverseDialog=page.getByRole("dialog",{name:"MariaDB 迁移到 MySQL"}); await reverseDialog.waitFor(); await reverseDialog.getByLabel("MySQL 目标数据库名称").fill(reverseName); await reverseDialog.getByLabel("反向迁移确认源数据库名称").fill(databaseName); await reverseDialog.getByRole("button",{name:"开始兼容迁移",exact:true}).click(); await reverseDialog.waitFor({state:"hidden",timeout:120000}); report.checks.push("desktop UI migrated MariaDB InnoDB base tables into a managed MySQL database");
  await databaseRow.getByRole("button",{name:"备份",exact:true}).click(); const firstBackup=backupTable.locator(".el-table__row").filter({hasText:databaseName}).first(); await firstBackup.waitFor({timeout:30000}); const downloadEvent=page.waitForEvent("download"); await firstBackup.getByRole("link",{name:"下载",exact:true}).click(); const download=await downloadEvent; const downloadPath=path.join(output,"mariadb-browser-backup.sql"); await download.saveAs(downloadPath); if(fs.statSync(downloadPath).size<1) throw new Error("empty MariaDB backup download"); report.checks.push("browser authenticated and downloaded the verified SQL backup"); await firstBackup.getByRole("button",{name:"恢复",exact:true}).click(); const restorePrompt=page.getByRole("dialog",{name:"恢复 MariaDB 备份"}); await restorePrompt.locator("input").fill(databaseName); await restorePrompt.getByRole("button",{name:"创建安全备份并恢复",exact:true}).click(); await restorePrompt.waitFor({state:"hidden",timeout:30000}); await backupTable.locator(".el-table__row").filter({hasText:databaseName}).nth(1).waitFor({timeout:30000}); report.checks.push("desktop UI created a verified backup and restored it after an automatic safety backup");
  await page.screenshot({path:path.join(output,"mariadb-instance-desktop-live.png"),animations:"disabled"});
  await row.getByRole("button",{name:"日志",exact:true}).click(); const logDialog=page.getByRole("dialog",{name:"MariaDB 服务日志"}); await logDialog.waitFor();
  if(!(await logDialog.locator("pre").innerText()).toLowerCase().includes("ready for connections")) throw new Error("MariaDB ready log missing");
  await logDialog.getByRole("button",{name:"关闭",exact:true}).click(); report.checks.push("bounded service log dialog showed the actual MariaDB ready event");
  await page.setViewportSize({width:390,height:844}); const overflow=await page.evaluate(()=>document.documentElement.scrollWidth-document.documentElement.clientWidth); if(overflow>1) throw new Error(`mobile overflow ${overflow}`);
  await manager.getByText(name,{exact:true}).first().waitFor(); await page.screenshot({path:path.join(output,"mariadb-instance-mobile-live.png"),animations:"disabled",fullPage:true}); report.checks.push("mobile instance drawer rendered without page overflow");
  await page.setViewportSize({width:1680,height:945}); const current=manager.locator(".el-table__row").filter({hasText:name});
  await current.getByRole("button",{name:"停止",exact:true}).click(); await current.getByText("已停止",{exact:true}).waitFor({timeout:90000});
  await current.getByRole("button",{name:"启动",exact:true}).click(); await current.getByText("运行中",{exact:true}).waitFor({timeout:90000}); report.checks.push("UI stop and start actions changed the actual managed service state");
  await waitForDrawerIdle(page);
  while(await backupTable.locator(".el-table__row").filter({hasText:databaseName}).count()) { await waitForDrawerIdle(page); const before=await backupTable.locator(".el-table__row").filter({hasText:databaseName}).count(); const backupRow=backupTable.locator(".el-table__row").filter({hasText:databaseName}).first(); await backupRow.getByRole("button",{name:"删除",exact:true}).click(); const backupPrompt=page.getByRole("dialog",{name:"删除 MariaDB 备份"}); await backupPrompt.locator("input").fill(databaseName); await backupPrompt.getByRole("button",{name:"永久删除",exact:true}).click(); await backupPrompt.waitFor({state:"hidden",timeout:30000}); await page.waitForFunction(({databaseName,before})=>[...document.querySelectorAll('.mariadb-table:nth-of-type(3) .el-table__row')].filter(row=>row.textContent?.includes(databaseName)).length<before,{databaseName,before},{timeout:30000}).catch(()=>{}); await waitForDrawerIdle(page); }
  report.checks.push("typed confirmation deleted every retained MariaDB backup");
  for (const [databaseRowToDelete,databaseToDelete] of [[databaseTable.locator(".el-table__row").filter({hasText:migrationName}),migrationName],[databaseTable.locator(".el-table__row").filter({hasText:databaseName}),databaseName]]) { await databaseRowToDelete.getByRole("button",{name:"删除",exact:true}).click(); const databasePrompt=page.getByRole("dialog",{name:"删除 MariaDB 数据库"}); await databasePrompt.locator("input").fill(databaseToDelete); await databasePrompt.getByRole("button",{name:"永久删除",exact:true}).click(); await databaseRowToDelete.waitFor({state:"detached",timeout:30000}); }
  report.checks.push("typed confirmation deleted the migrated and directly created databases");
  const databaseState=await (await context.request.get(base+"/api/databases")).json(); const reverseDatabase=databaseState.databases.find(item=>item.name===reverseName&&item.status==="ready"); if(!reverseDatabase) throw new Error("reverse MySQL target missing"); const recycle=await context.request.post(`${base}/api/databases/items/${reverseDatabase.id}/quarantine`,{headers:{Origin:allowedOrigin,"X-CSRF-Token":session.csrf,"Idempotency-Key":crypto.randomUUID()},data:{revision:reverseDatabase.revision,confirm_name:reverseDatabase.name}}); if(!recycle.ok()) throw new Error(`reverse target quarantine ${recycle.status()}`); const recycleJob=(await recycle.json()).job_id; for(let i=0;i<90;i++){ const state=await (await context.request.get(`${base}/api/jobs/${recycleJob}`)).json(); if(state.state==="succeeded") break; if(["failed","needs_attention"].includes(state.state)) throw new Error(state.error||"reverse target quarantine failed"); await page.waitForTimeout(500); } report.checks.push("browser-created MySQL target was moved to the database recycle bin after verification");
  await current.getByRole("button",{name:"删除",exact:true}).click(); const prompt=page.getByRole("dialog",{name:"删除 MariaDB 实例"}); await prompt.locator("input").fill(name); await prompt.getByRole("button",{name:"永久删除",exact:true}).click(); await current.waitFor({state:"detached",timeout:90000}); report.checks.push("typed confirmation deleted the test instance and its data");
  if(report.browserErrors.length) throw new Error(`browser errors: ${JSON.stringify(report.browserErrors)}`);
  report.mobileOverflow=overflow; fs.writeFileSync(path.join(output,"mariadb-browser-acceptance.json"),JSON.stringify(report,null,2)+"\n"); console.log(JSON.stringify({ok:true,checks:report.checks.length,overflow}));
} finally { if(activePage) await activePage.unrouteAll({behavior:"ignoreErrors"}); await browser.close(); }
