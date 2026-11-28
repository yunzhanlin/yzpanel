import { chromium } from '../web/node_modules/playwright-core/index.mjs';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const base = process.env.PANEL_QA_BASE || 'http://127.0.0.1:19113';
const access = JSON.parse(fs.readFileSync(process.env.PANEL_QA_ACCESS || '/Volumes/MacSSD/MacData/PanelDev/private/debian12-install-access.json', 'utf8'));
const output = path.resolve(process.env.PANEL_QA_OUTPUT || '.local/m112-php-schedule-browser');
fs.mkdirSync(output, {recursive:true});
const browser = await chromium.launch({channel:'chrome',headless:true});
const page = await browser.newPage({viewport:{width:1672,height:941}});
const errors=[];
page.on('pageerror', e=>errors.push(e.message));
let csrf='', schedule;
async function api(endpoint, method='GET',body) {
 const r=await page.request.fetch(base+'/api'+endpoint,{method,headers:{Origin:base,'X-CSRF-Token':csrf,'Idempotency-Key':crypto.randomUUID()},data:body});
 if(!r.ok())throw new Error(`${endpoint}: HTTP ${r.status()}`);
 return r.json();
}
try {
 csrf=(await api('/login','POST',{username:access.username,password:access.password})).csrf;
 await page.goto(base+'/');
 await page.locator('nav').getByRole('button',{name:'计划任务',exact:true}).click();
 await page.locator('.schedule-page .el-loading-mask:visible').waitFor({state:'hidden'});
 await page.locator('.schedule-page').waitFor();
 await page.getByRole('button',{name:/添加任务|创建计划任务/}).filter({visible:true}).first().click();
 const dialog=page.getByRole('dialog',{name:'创建计划任务'});
 await dialog.getByLabel('任务名称',{exact:true}).fill('M112 PHP 浏览器验收 '+crypto.randomBytes(4).toString('hex'));
 await dialog.locator('.el-form-item').filter({has:page.getByText('任务类型',{exact:true})}).locator('.el-select__wrapper').click();
 await page.getByRole('option',{name:'Shell / 网站 PHP 脚本',exact:true}).click();
 await dialog.getByText('网站 PHP',{exact:true}).click();
 await dialog.getByLabel('PHP 文件路径',{exact:true}).fill('index.php');
 await dialog.locator('.el-form-item').filter({has:page.getByText('启用状态',{exact:true})}).locator('.el-switch').click();
 await page.screenshot({path:path.join(output,'php-dialog-desktop.png')});
 await page.setViewportSize({width:390,height:844});
 await page.locator('.el-overlay-dialog').filter({visible:true}).evaluate(el=>{el.scrollTop=0});
 await page.screenshot({path:path.join(output,'php-dialog-mobile.png')});
 const overflow=await page.evaluate(()=>Math.max(0,document.documentElement.scrollWidth-innerWidth));
 if(overflow)throw new Error('mobile horizontal overflow '+overflow);
 await page.setViewportSize({width:1672,height:941});
 const saved=page.waitForResponse(r=>r.url()===base+'/api/schedules'&&r.request().method()==='POST');
 await dialog.getByRole('button',{name:'保存计划',exact:true}).click();
 const response=await saved;
 if(!response.ok())throw new Error('schedule save failed');
 schedule=await response.json();
 if(!schedule.script_site_id || schedule.script!=='index.php' || schedule.release_id!=='php-8.4.25' || schedule.enabled)throw new Error('PHP schedule saved incorrectly');
 const row=page.locator('.el-table__row').filter({hasText:schedule.name}).first();
 await row.getByRole('button',{name:'立即执行',exact:true}).click();
 let run;
 for(let n=0;n<120;n++) {
  run=(await api('/schedules/runs?limit=100')).runs.find(r=>r.schedule_id===schedule.id);
  if(run && ['succeeded','failed'].includes(run.state))break;
  await page.waitForTimeout(500);
 }
 if(run?.state!=='succeeded'||!run.log.includes('data-php-runtime="8.4.25"'))throw new Error('real PHP run failed: '+JSON.stringify(run));
 await row.getByRole('button',{name:'日志',exact:true}).click();
 await page.getByRole('dialog',{name:/执行日志/}).waitFor();
 await page.screenshot({path:path.join(output,'php-execution-log.png')});
 if(errors.length)throw new Error(errors.join('\n'));
 fs.writeFileSync(path.join(output,'result.json'),JSON.stringify({ok:true,browserErrors:errors,mobileOverflow:overflow,schedule_id:schedule.id,run},null,2));
 console.log('PHP browser creation, real execution, logs and mobile layout passed');
} catch(e) {
 await page.screenshot({path:path.join(output,'failure.png')});
 fs.writeFileSync(path.join(output,'failure.txt'),await page.locator('body').innerText());
 throw e;
} finally {
 if(schedule) await api('/schedules/'+schedule.id,'DELETE',{revision:schedule.revision,confirm_name:schedule.name});
 await api('/logout','POST',{});
 await browser.close();
}
