import {chromium} from '../web/node_modules/playwright-core/index.mjs';
import fs from 'node:fs';
const a=JSON.parse(fs.readFileSync('/Volumes/MacSSD/MacData/PanelDev/private/access.json','utf8'));
const browser=await chromium.launch({channel:'chrome',headless:true});
try {
 const page=await browser.newPage({viewport:{width:1440,height:1080}});
 await page.goto(a.url);await page.getByLabel('用户名',{exact:true}).fill(a.username);await page.getByLabel('密码',{exact:true}).fill(a.password);await page.getByRole('button',{name:'进入工作台'}).click();await page.getByRole('heading',{name:'服务器总览'}).waitFor();await page.locator('nav').getByRole('button',{name:'数据库',exact:true}).click();await page.locator('.database-instance').first().waitFor();
 await page.evaluate(()=>scrollTo(0,0));await page.screenshot({path:'docs/screenshots/mysql-desktop-viewport.png',animations:'disabled'});
 await page.setViewportSize({width:390,height:844});await page.locator('.database-mobile-list').first().getByRole('button',{name:'连接信息'}).first().waitFor();
 await page.locator('.database-mobile-list').first().screenshot({path:'docs/screenshots/mysql-mobile-actions.png',animations:'disabled'});
 const width=await page.evaluate(()=>document.documentElement.scrollWidth);if(width>390)throw Error('mobile overflow');
 console.log('Captured actual database desktop viewport and visible mobile actions');
} finally {await browser.close()}
