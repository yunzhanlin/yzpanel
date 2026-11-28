#!/usr/bin/env node
import { chromium } from "../web/node_modules/playwright-core/index.mjs";
import fs from "node:fs";
import path from "node:path";
const base=process.env.PANEL_BASE||"http://127.0.0.1:19129";
const origin=process.env.PANEL_ORIGIN||"http://127.0.0.1:19100";
const access=JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE||"/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json","utf8"));
const output=path.resolve("docs/screenshots/apache-x86");fs.mkdirSync(output,{recursive:true});
const report={checks:[],browserErrors:[]};const browser=await chromium.launch({channel:"chrome",headless:true});
try{
 const context=await browser.newContext({viewport:{width:1680,height:945},deviceScaleFactor:1});
 const page=await context.newPage();
 const login=await context.request.post(base+"/api/login",{headers:{Origin:origin},data:{username:access.username,password:access.password}});if(!login.ok())throw new Error(`login ${login.status()}`);
 await page.route("**/api/**",async route=>{const response=await route.fetch({headers:{...route.request().headers(),origin}});await route.fulfill({response});});
 page.on("pageerror",e=>report.browserErrors.push(e.message));page.on("console",m=>{if(m.type()==="error"&&!m.text().startsWith("Failed to load resource:"))report.browserErrors.push(m.text());});
 await page.goto(base);await page.getByRole("heading",{name:"服务器总览"}).waitFor();await page.locator("nav").getByRole("button",{name:"软件商店",exact:true}).click();
 const card=page.locator("article.runtime-card").filter({has:page.getByRole("heading",{name:"Apache",exact:true})});await card.waitFor();
 await card.getByText("2.4.68",{exact:false}).first().waitFor();await card.getByRole("button",{name:"设置",exact:true}).waitFor();await card.getByRole("button",{name:"版本管理",exact:true}).waitFor();
 const installed=page.locator(".installed-runtime").filter({hasText:"Apache 2.4.68"});if(await installed.count()!==1)throw new Error("Apache inventory row missing");
 report.checks.push("software store renders the Apache card, exact version and installed inventory state");
 const overflow=await page.evaluate(()=>document.documentElement.scrollWidth-document.documentElement.clientWidth);if(overflow>1)throw new Error(`desktop overflow ${overflow}`);
 await page.screenshot({path:path.join(output,"software-store-apache-desktop.png"),animations:"disabled"});
 report.checks.push("1680 by 945 desktop store renders without horizontal overflow");
 await page.setViewportSize({width:390,height:844});const mobileOverflow=await page.evaluate(()=>document.documentElement.scrollWidth-document.documentElement.clientWidth);if(mobileOverflow>1)throw new Error(`mobile overflow ${mobileOverflow}`);
 await card.waitFor();await page.screenshot({path:path.join(output,"software-store-apache-mobile.png"),animations:"disabled",fullPage:true});report.checks.push("390 by 844 software store remains responsive");
 if(report.browserErrors.length)throw new Error(JSON.stringify(report.browserErrors));report.desktopOverflow=overflow;report.mobileOverflow=mobileOverflow;
 fs.writeFileSync(path.join(output,"apache-browser-acceptance.json"),JSON.stringify(report,null,2)+"\n");console.log(JSON.stringify({ok:true,checks:report.checks.length,overflow,mobileOverflow}));
}finally{await browser.close();}
