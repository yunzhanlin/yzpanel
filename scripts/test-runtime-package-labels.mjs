import test from'node:test';import assert from'node:assert/strict';import{readFileSync}from'node:fs';import ts from'../web/node_modules/typescript/lib/typescript.js';
async function load(name){const source=readFileSync(new URL('../web/src/'+name,import.meta.url),'utf8'),code=ts.transpileModule(source,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText;return import('data:text/javascript;base64,'+Buffer.from(code).toString('base64'))}
const{registryUpdateBadge,registryUpdateActionLabel,registryManualUpdateReview}=await load('registryUpdateLabel.ts'),{registryVersionLabel}=await load('registryVersionLabel.ts');
test('runtime program detection is never labelled as an applied application package',()=>{
 const state={installed:true,state_known:true,version_known:true,installed_version:'1.30.6',version_source:'upstream-runtime',update_available:true,update_supported:true,update_kind:'runtime-package-review'};
 assert.equal(registryVersionLabel('runtime','1.30.6-compat2',state),'运行时程序 1.30.6 · 仓库安装包 1.30.6-compat2（应用包修订待核对）');assert.equal(registryUpdateBadge(state),'应用包待核对');assert.equal(registryUpdateActionLabel(state),'核对应用包');assert.equal(registryManualUpdateReview(state),false);
 assert.equal(registryVersionLabel('runtime','1.30.6-compat2',{...state,version_source:'application-receipt',installed_version:'1.30.6-compat1'}),'已安装应用包 1.30.6-compat1 · 仓库安装包 1.30.6-compat2');
});
test('manual host Docker and compose review do not grant automatic replacement',()=>{
 for(const state of [{update_kind:'runtime-host-review',update_supported:false},{update_kind:'compose-review',update_supported:false}])assert(registryManualUpdateReview(state));
 assert.equal(registryUpdateActionLabel({update_kind:'runtime-host-review',update_supported:false}),'核对 Docker 宿主');assert.equal(registryUpdateActionLabel({update_kind:'compose-review',update_supported:false}),'核对容器更新');assert.equal(registryUpdateActionLabel({update_kind:'runtime-package-review',update_supported:false}),'需升级面板');
 assert.equal(registryUpdateActionLabel({update_kind:'module',update_supported:true}),'更新应用');assert.equal(registryUpdateBadge({update_kind:'module'}),'有新版');assert.equal(registryManualUpdateReview({update_kind:'untrusted-kind'}),false);
});
test('Socket protocol migration has a distinct manual-only label and cannot submit an original TCP update',async()=>{
 for(const supported of [false,true]){
  const state={update_kind:'memcached-unix-migration',update_supported:supported,update_detail:'新版是独立 Socket；保留旧 TCP 实例，不原地替换'};
  assert.equal(registryUpdateBadge(state),'需新建 Socket 实例');assert.equal(registryUpdateActionLabel(state),'查看迁移方案');assert(registryManualUpdateReview(state));
  const f=actualUpdate(state);await f.fn({id:'memcached',version:'1.6.45-compat4'});assert.equal(f.events.filter(e=>e[0]==='api').length,0);assert.deepEqual(f.events,[['warning',state.update_detail]]);assert.deepEqual(f.b.registryInstalling.value,[]);
 }
});
test('actual store template retains backend update, stale-source and navigation boundaries',()=>{
 const app=readFileSync(new URL('../web/src/App.vue',import.meta.url),'utf8');
 assert(app.includes('registryUpdateBadge(registryStatus(app.id))'));
 assert(app.includes('registryUpdateActionLabel(registryStatus(app.id))'));
 assert.match(app,/registryInstalling\.value\.includes\(app.id\) \|\| appRegistry\.value\.source\.stale/);
 const start=app.indexOf('function submitStoreUpdate'), end=app.indexOf('async function reloadStoreNginx',start);
 const route=app.slice(start,end);
 assert.match(route,/storeUpdateDisabled\(app\) \|\| status\?\.update_available !== true/);
 assert.match(route,/if \(status.update_supported\) void updateRegistryApp\(app\)/);
 assert.match(route,/registryManualUpdateReview\(status\)\) openRegistryUpdateReview\(app\)/);
});

function actualUpdate(status){
 const source=readFileSync(new URL('../web/src/App.vue',import.meta.url),'utf8').split('<script setup lang="ts">')[1].split('</script>')[0],ast=ts.createSourceFile('App.ts',source,ts.ScriptTarget.Latest,true,ts.ScriptKind.TS),fn=ast.statements.find(n=>ts.isFunctionDeclaration(n)&&n.name?.text==='updateRegistryApp');assert(fn);
 const helper=ast.statements.find(n=>ts.isFunctionDeclaration(n)&&n.name?.text==='signedRegistrySecurityApp');assert(helper);
 const compiled=ts.transpileModule(helper.getText(ast)+'\n'+fn.getText(ast),{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText,events=[],b={isSecuritySoftware:id=>['nginx-waf','system-hardening','intrusion-prevention'].includes(id),registrySecurityReady:{value:true},pendingRegistrySecurity:()=>undefined,securityRecoveryBlocked:()=>false,appRegistry:{value:{source:{stale:false}}},registryManualUpdateReview,registryStatus:()=>status,registryInstalling:{value:[]},ElMessage:{warning:message=>events.push(['warning',message]),success:message=>events.push(['success',message]),error:message=>events.push(['error',message])},api:async(...args)=>{events.push(['api',...args]);return{job_id:'actual-returned-fixture-job'}},refresh:async()=>events.push(['refresh']),revealJob:async id=>events.push(['reveal',id]),memcachedAppUpdate:{value:null}};
 return{fn:new Function('b','with(b){'+compiled+';return updateRegistryApp;}')(b),events,b};
}
test('actual selected frontend handler never submits a host/manual or unsupported update',async()=>{
 for(const status of [{update_kind:'runtime-host-review',update_supported:false},{update_kind:'runtime-package-review',update_supported:false},{update_kind:'compose-review',update_supported:false},undefined]){
  const f=actualUpdate(status);await f.fn({id:'docker-manager'});assert.equal(f.events.filter(e=>e[0]==='api').length,0);assert.equal(f.events[0][0],'warning');assert.deepEqual(f.b.registryInstalling.value,[]);
 }
});
test('actual selected package review handler posts one original version/hash update, reveals original job and claims only submission',async()=>{
 const f=actualUpdate({update_kind:'runtime-package-review',update_supported:true}),app={id:'nginx',name:'Nginx',version:'1.30.6-compat1',sha256:'a'.repeat(64)};await f.fn(app);
 assert.deepEqual(f.events.filter(e=>e[0]==='api'),[['api','/app-registry/nginx/update','POST',{expected_version:app.version,expected_sha256:app.sha256}]]);assert(f.events.some(e=>e[0]==='reveal'&&e[1]==='actual-returned-fixture-job'));assert(f.events.some(e=>e[0]==='success'&&e[1].includes('核对/安装')&&e[1].includes('成功完成后才记录版本')));assert.deepEqual(f.b.registryInstalling.value,[]);
});

test('drifted legacy WAF is a configuration review, not missing-handler advice or permission to update',async()=>{
 for(const supported of [false,true]){
  const status={update_kind:'waf-config-review',update_supported:supported,update_detail:'旧版 WAF 配置需要核对；未提交更新'};
  assert.equal(registryUpdateBadge(status),'配置待核对');assert.equal(registryUpdateActionLabel(status),'核对 WAF 配置');assert(registryManualUpdateReview(status));
  const f=actualUpdate(status);await f.fn({id:'nginx-waf',name:'Nginx 请求防火墙'});assert.equal(f.events.filter(e=>e[0]==='api').length,0);assert.deepEqual(f.events,[['warning',status.update_detail]]);assert.deepEqual(f.b.registryInstalling.value,[]);
 }
});

const incompatibleUpdate = {update_available:true,update_supported:false,update_kind:'platform-incompatible'};
assert.equal(registryUpdateActionLabel(incompatibleUpdate),'新版系统不兼容');
assert.equal(registryUpdateBadge(incompatibleUpdate),'新版系统不兼容');
assert.equal(registryManualUpdateReview(incompatibleUpdate),false);

test('existing unverified PHP directory requires review and never submits the update', async () => {
 const status = {update_available:true,update_supported:false,update_kind:'runtime-record-review',update_detail:'目标 PHP 目录已存在，但未通过运行时完整性校验。'};
 const {registryUnavailableLabel}=await load('registryAvailability.ts');
 assert.equal(registryUpdateBadge(status),'版本待核对');
 assert.equal(registryUpdateActionLabel(status),'核对版本记录');
 assert.equal(registryUnavailableLabel(status),'版本待核对');
 const {fn,events}=actualUpdate(status);
 await fn({id:'php-85',name:'PHP 8.5'});
 assert.deepEqual(events,[['warning',status.update_detail]]);
});
