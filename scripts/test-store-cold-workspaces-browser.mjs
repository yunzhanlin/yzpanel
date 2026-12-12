import assert from 'node:assert/strict';
import { chromium } from '../web/node_modules/playwright-core/index.mjs';

const base = process.env.PANEL_BASE || 'http://127.0.0.1:15391/';
const release = {id:'php-8.5.13',family:'php',version:'8.5.13',binary:'php-fpm',status:'installed'};
const php = {id:'php-85',provider:'runtime',version:'8.5.13-compat1',target:release.id,name:'PHP 8.5',
  stage:'ready',manage_route:'runtimes',category:'deployment',summary:'PHP-FPM',capabilities:[],risk:'current',
  sha256:'a'.repeat(64)};
const phpMyAdmin = {id:'phpmyadmin',provider:'compose',version:'5.2.3-compat3',target:'phpmyadmin-523-php8337',
  name:'phpMyAdmin',stage:'ready',manage_route:'docker',category:'deployment',summary:'数据库管理',
  capabilities:[],risk:'current',sha256:'b'.repeat(64)};
const mysqlRelease = {id:'mysql-8.4.13.1',family:'mysql',version:'8.4.13.1',binary:'mysqld',status:'installed'};
const mysql = {id:'mysql',provider:'runtime',version:'8.4.13.1-compat1',target:mysqlRelease.id,name:'MySQL',
  stage:'ready',manage_route:'databases',category:'deployment',summary:'MySQL 服务',capabilities:[],risk:'current',
  sha256:'c'.repeat(64)};
const servers = [
  {id:'f'.repeat(32),name:'其他 MySQL 实例',release_id:'mysql-9.7.0',port:13306,status:'stopped'},
  {id:'a'.repeat(32),name:'所选 MySQL 实例',release_id:mysqlRelease.id,port:13307,status:'stopped'},
];
const projects = [
  {id:'d'.repeat(32),name:'数据库管理项目',template_id:phpMyAdmin.target,engine_name:'qa-pma',state:'running',containers:1,running:1,services:1},
  {id:'e'.repeat(32),name:'其他容器项目',template_id:'nginx-static',engine_name:'qa-nginx',state:'running',containers:1,running:1,services:1},
];
const cases = [
  {app:php,workspaceChunk:/PHPExtensionManager-[^/]+\.js$/},
  {app:phpMyAdmin,workspaceChunk:/DockerManager-[^/]+\.js$/},
  {app:mysql,workspaceChunk:/MySQLRuntimeManager-[^/]+\.js$/},
];
const mock = {
  '/api/bootstrap': {initialized:true},
  '/api/me': {username:'qa',csrf:'fixture',role:'admin',menu_ids:['overview','runtimes','sites','system-tools','databases'],site_ids:[],user_id:'c'.repeat(32)},
  '/api/runtimes': {installed:[release,mysqlRelease],catalog:[
    {family:'php',name:'PHP',releases:[release]},
    {family:'mysql',name:'MySQL',releases:[mysqlRelease]},
  ]},
  '/api/software': {catalog:[],status:[]},
  '/api/app-registry': {source:{source:'signed-fixture',stale:false},catalog:{schema_version:1,apps:[php,phpMyAdmin,mysql]},
    status:[
      {id:php.id,installed:true,healthy:true,supported:true,state_known:true,installed_runtime_version:release.version},
      {id:phpMyAdmin.id,installed:true,healthy:true,supported:true,state_known:true},
      {id:mysql.id,installed:true,healthy:true,supported:true,state_known:true,installed_runtime_version:mysqlRelease.version},
    ]},
  '/api/docker/projects': {projects},
  '/api/databases': {servers, actual:{servers:[]}},
  '/api/databases/connections': {sampled_at:'2026-12-10T07:00:00Z',connections:[]},
  '/api/sites': [],
  '/api/certificates': [],
  '/api/overview': null,
};
const browser = await chromium.launch({channel:'chrome',headless:true});
try {
  for (const {app,workspaceChunk} of cases) {
    for (const leave of [false,true]) {
      const context = await browser.newContext({serviceWorkers:'block',viewport:{width:1300,height:900}});
      const page = await context.newPage();
      page.setDefaultTimeout(14000);
      const errors = [];
      page.on('pageerror',error=>errors.push(error.name));
      await page.route('**/api/**',async route => {
        const path = new URL(route.request().url()).pathname;
        return route.fulfill({json: Object.hasOwn(mock,path) ? mock[path] : {}});
      });
      let pendingResponse;
      const gate = new Promise(resolve=>{pendingResponse=resolve;});
      await page.route(workspaceChunk,async route => {
        await gate;
        await route.continue();
      });
      await page.goto(base,{waitUntil:'domcontentloaded'});
      const nav = page.getByRole('navigation',{name:'服务器管理'});
      const requested = page.waitForRequest(request=>workspaceChunk.test(new URL(request.url()).pathname));
      await nav.getByRole('button',{name:'软件商店',exact:true}).click();
      await requested;
      await page.getByRole('searchbox',{name:'搜索软件',exact:true}).fill(app.name);
      const card = page.locator('.registry-runtime-card').filter({has:page.getByRole('heading',{name:app.name,exact:true})});
      await card.getByRole('button',{name:'打开管理',exact:true}).click();
      const modal = app === php ? page.locator('.php-extension-dialog:visible') :
        page.locator(app===mysql?'[data-service=mysql]:visible':'[data-service=phpmyadmin]:visible');
      assert.equal(await modal.count(),0);
      if (leave) await nav.getByRole('button',{name:'网站',exact:true}).click();
      const loading = page.waitForResponse(response=>workspaceChunk.test(new URL(response.url()).pathname));
      pendingResponse();
      assert.equal((await loading).status(),200);
      if (leave) {
        await nav.getByRole('button',{name:'软件商店',exact:true}).click();
        await page.getByRole('searchbox',{name:'搜索软件',exact:true}).fill(app.name);
        await card.getByRole('button',{name:'打开管理',exact:true}).waitFor();
        assert.equal(await modal.count(),0);
        await card.getByRole('button',{name:'打开管理',exact:true}).click();
      }
      if (app === php) {
        await modal.locator('.svc-ver').filter({hasText:/^8\.5\.13$/}).waitFor();
        assert.equal(await modal.locator('[data-page=overview]').getAttribute('aria-current'),'page');
      } else if (app === mysql) {
        await modal.getByText('所选 MySQL 实例',{exact:true}).waitFor();
        assert.equal(await modal.locator('[data-page=service]').getAttribute('aria-current'),'page');
        assert.equal(await modal.getByText('其他 MySQL 实例',{exact:true}).count(),0);
      } else {
        await modal.getByText('数据库管理项目',{exact:true}).waitFor();
        assert.equal(await modal.getByText('其他容器项目',{exact:true}).count(),0);
      }
      assert.deepEqual(errors,[]);
      await context.close();
    }
  }
  console.log(JSON.stringify({browserFixture:true,realBuiltFrontend:true,firstClickWaitedForChunk:true,
    navigationDiscardedOldOpenRequest:true,verifiedExactPHPVersion:true,verifiedPhpMyAdminProjectScope:true,verifiedExactMySQLInstance:true}));
} finally {
  await browser.close();
}
