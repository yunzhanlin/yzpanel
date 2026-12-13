import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import ts from '../web/node_modules/typescript/lib/typescript.js';

const source = fs.readFileSync(new URL('../web/src/softwareRouting.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source, {compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText;
const {isSecuritySoftware, softwareManagerKind} = await import('data:text/javascript;base64,' + Buffer.from(js).toString('base64'));
const modules = ['site-diagnosis','network-threat-detection','website-analytics','files-sync','daily-report','website-statistics-v2','enterprise-tamper-proof','load-balance','mobile-pwa','apache-waf','php-code-security','task-manager','website-tamper-proof','user-manager','file-monitor','disk-analysis','platform-ops','nfs-manager','pm2-manager','pure-ftpd'];

test('only the three security handlers may use the security manager', () => {
  for (const id of ['nginx-waf','system-hardening','intrusion-prevention']) {
    assert.equal(isSecuritySoftware(id), true);
    assert.equal(softwareManagerKind({id,family:'security'}), 'security');
  }
});
test('all 20 compiled modules resolve to their own module manager', () => {
  for (const id of modules) {
    assert.equal(isSecuritySoftware(id), false, id);
    assert.equal(softwareManagerKind({id,family:'module'}), 'module', id);
  }
});
test('unknown families and malformed module targets fail closed', () => {
  for (const app of [{id:'unknown',family:'security'},{id:'website-analytics',family:'unknown'},{id:'../../intrusion-prevention',family:'module'},{id:'',family:'module'}]) assert.equal(softwareManagerKind(app), null);
});
test('all card actions use the shared routing and SSH fields have an explicit ID guard', () => {
  const app = fs.readFileSync(new URL('../web/src/App.vue', import.meta.url), 'utf8');
  const security = fs.readFileSync(new URL('../web/src/SecurityAppManager.vue', import.meta.url), 'utf8');
  assert(!app.includes('@click="softwareManager?.show'));
  assert(!app.includes(': softwareManager?.install'));
  assert(app.includes('@click="openSoftwareApp(app)"'));
  assert(app.includes('expected_sha256: app.sha256'));
  assert(security.includes('v-else-if="selected.id === \'intrusion-prevention\'"'));
  assert(security.includes('!isSecuritySoftware(app.id)'));
  assert(security.includes('!isSecuritySoftware(selected.value.id)'));
});

test('store opens Nginx directly and preserves permission-scoped Redis navigation', async () => {
  const {createRequire}=await import('node:module');
  const {ref,watch,nextTick,effectScope}=createRequire(import.meta.url)('../web/node_modules/vue');
  const app=fs.readFileSync(new URL('../web/src/App.vue',import.meta.url),'utf8');
  const start=app.indexOf('watch([redisManager, view, pendingRedisOpen,');
  const watchEnding = '}, { flush: "post" });';
  const redisWatchEnd = app.indexOf(watchEnding, start);
  const end = redisWatchEnd + watchEnding.length;
  const routeStart=app.indexOf('function openRegistryApp('),routeEnd=app.indexOf('async function installRegistryApp',routeStart);
  const clearStart=app.indexOf('function clearAccessData('),clearEnd=app.indexOf('  inventoryRefreshGate.reset()',clearStart);
  assert(start>=0&&redisWatchEnd>start&&routeStart>=0&&routeEnd>routeStart&&clearStart>=0&&clearEnd>clearStart);
  const pending=app.match(/^const pendingRedisOpen = ref<number \| null>\(null\);$/m)?.[0];assert(pending);
  const body=`let accessEpoch=3;${pending}\nconst pendingDockerOpen=ref(), pendingPHPOpen=ref(), pendingMySQLOpen=ref(), verifiedBalance=ref({id:"load-balance"});\n${app.slice(start,end)}\n${app.slice(routeStart,routeEnd)}\n${app.slice(clearStart,clearEnd)}}\nreturn {open:openRegistryApp,clear:clearAccessData,pending:pendingRedisOpen,verifiedBalance};`;
  const code=ts.transpileModule(body,{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
  function make(allowed=true,initialView='software'){
    const scope=effectScope(),manager=ref(null),view=ref(initialView),access=ref({}),permitted=ref(allowed),navigation=[],opened=[],inspections=[],runtimeSettings=[];
    const nginxManager=ref({ inspect: (...args)=>inspections.push(args) });
    const canReadPath=(_,path)=>permitted.value && path==='/runtimes/nginx/inspection';
    let control;scope.run(()=>{control=new Function('ref','watch','redisManager','view','accessPlan','canOpenView','go','nginxManager','canReadPath','openStoreRuntimeSettings',code)(ref,watch,manager,view,access,()=>permitted.value,key=>{navigation.push(key);view.value=key;},nginxManager,canReadPath,app=>runtimeSettings.push(app.id));});
    return {...control,manager,view,permitted,navigation,opened,inspections,runtimeSettings,mount:()=>{manager.value={open:()=>opened.push('opened')};},stop:()=>scope.stop()};
  }
  const target={id:'redis',provider:'runtime',manage_route:'databases'};
  let c=make();try{c.open(target);await nextTick();assert.deepEqual(c.navigation,['databases']);assert.equal(c.opened.length,0);c.mount();await nextTick();assert.equal(c.opened.length,1);assert.equal(c.pending.value,null);}finally{c.stop();}
  c=make(true,'databases');try{c.mount();await nextTick();c.open(target);c.open(target);await nextTick();assert.equal(c.opened.length,1);c.open(target);await nextTick();assert.equal(c.opened.length,2);}finally{c.stop();}
  c=make(true,'runtimes');try{c.open(target);await nextTick();assert.deepEqual(c.navigation,[]);assert.equal(c.opened.length,0);c.mount();await nextTick();assert.equal(c.opened.length,1);assert.equal(c.pending.value,null);}finally{c.stop();}
  c=make(true,'runtimes');try{c.open(target);c.view.value='sites';await nextTick();c.mount();await nextTick();assert.equal(c.opened.length,0);assert.equal(c.pending.value,null);}finally{c.stop();}
  c=make();try{c.open(target);await nextTick();c.view.value='sites';await nextTick();c.mount();await nextTick();assert.equal(c.opened.length,0);assert.equal(c.pending.value,null);}finally{c.stop();}
  c=make();try{c.open(target);await nextTick();c.permitted.value=false;await nextTick();c.mount();await nextTick();assert.equal(c.opened.length,0);assert.equal(c.pending.value,null);}finally{c.stop();}
  c=make();try{c.open(target);await nextTick();c.clear();assert.equal(c.verifiedBalance.value,undefined);c.mount();await nextTick();assert.equal(c.opened.length,0);assert.equal(c.pending.value,null);}finally{c.stop();}
  c=make(false);try{c.open(target);c.mount();await nextTick();assert.deepEqual(c.navigation,[]);assert.equal(c.opened.length,0);}finally{c.stop();}
  const nginx={id:'nginx',provider:'runtime',manage_route:'sites',version:'registry-version'};
  c=make(true,'runtimes');try{
    c.open(nginx);
    assert.deepEqual(c.inspections,[[]]);
    assert.deepEqual(c.navigation,[]);
    assert.equal(c.pending.value,null);
  }finally{c.stop();}
  c=make(false,'runtimes');try{
    c.open(nginx);
    assert.deepEqual(c.inspections,[]);
    assert.deepEqual(c.navigation,[]);
  }finally{c.stop();}
  c=make(true,'runtimes');try{
    c.open({id:'mysql',provider:'runtime',manage_route:'databases'});
    c.open({id:'php-85',provider:'runtime',manage_route:'runtimes'});
    assert.deepEqual(c.runtimeSettings,['mysql','php-85']);
    assert.deepEqual(c.navigation,[]);
  }finally{c.stop();}
  c=make();try{
    c.open({id:'other-runtime',provider:'runtime',manage_route:'sites'});
    assert.deepEqual(c.navigation,['sites']);
    assert.deepEqual(c.inspections,[]);
  }finally{c.stop();}
});
