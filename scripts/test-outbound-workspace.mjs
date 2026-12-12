import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import ts from '../web/node_modules/typescript/lib/typescript.js';
import {validAccessPlan,canOpenView} from '../web/src/menuPermissions.ts';
const deferred=ts.transpileModule(readFileSync(new URL('../web/src/deferredWorkspace.ts',import.meta.url),'utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText;
const {scopeWorkspaceAPI}=await import('data:text/javascript;base64,'+Buffer.from(deferred).toString('base64'));
const source=readFileSync(new URL('../web/src/App.vue',import.meta.url),'utf8');
const start=source.indexOf('const canConfigureOutbound = computed(');
const end=source.indexOf('const theme = ref<',start);
assert(start>0&&end>start);
const actual=ts.transpileModule(source.slice(start,end),{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
const computed=get=>({get value(){return get();}});
function workspace(access={role:'admin',menu_ids:['panel-access']}){
  const calls=[];
  const state={computed,validAccessPlan,canOpenView,scopeWorkspaceAPI,accessEpoch:1,accessPlan:{value:access},csrf:{value:'own-session-one'},user:{value:'own-admin'},accountChanging:{value:false},view:{value:'panel-access'},settingsTab:{value:'notice'},go(key){this.view.value=key;},api:async(...args)=>{calls.push(args);return {own:true};}};
  // Execute the production predicates and request factory, not a test copy.
  const handlers=new Function('state','with(state){'+actual+';return {canConfigureOutbound,outboundNotificationsAPI,openOutboundSettings};}')(state);
  return {state,handlers,calls};
}
test('shipping shell actually imports and mounts the outbound workspace within notification settings',()=>{
  assert.match(source,/defineAsyncComponent\(\(\) => import\("\.\/OutboundNotifications\.vue"\)\)/);
  assert.match(source,/<template v-else-if="settingsTab === 'notice'">[\s\S]*?<OutboundNotifications v-if="canConfigureOutbound" :key="csrf" :api="outboundNotificationsAPI"[\s\S]*?<NotificationManager[\s\S]*?<\/template>/);
  const component=readFileSync(new URL('../web/src/OutboundNotifications.vue',import.meta.url),'utf8');
  assert.match(component,/onBeforeUnmount\(\(\) => \{ mounted = false; clearCredentials\(\)/);
});
test('entering a verified Daily archive reads its first page; leaving cancels without reading another page',()=>{
  const archive=readFileSync(new URL('../web/src/DailyReportArchive.vue',import.meta.url),'utf8');
  const begin=archive.indexOf('watch(()=>[props.active,props.enabled,props.dateRangeSupported]');
  const end=archive.indexOf('onBeforeUnmount(reset);',begin);
  assert(begin>0&&end>begin);
  const actualWatch=ts.transpileModule(archive.slice(begin,end),{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
  for(const [active,enabled] of [[false,false],[false,true],[true,false],[true,true]]){
    const props={active,enabled,dateRangeSupported:false},events=[];let observe,scope;
    new Function('props','reset','load','watch',actualWatch)(props,()=>events.push(['reset']),offset=>events.push(['load',offset]),(getter,callback,options)=>{assert.equal(options.flush,'sync');assert.equal(options.immediate,true);observe=callback;scope=getter;callback();});
    assert.deepEqual(events,active&&enabled?[['reset'],['load',0]]:[['reset']]);
    events.length=0;props.active=false;observe();assert.deepEqual(events,[['reset']]);
    events.length=0;props.active=true;props.enabled=false;observe();assert.deepEqual(events,[['reset']]);
    events.length=0;props.enabled=true;observe();assert.deepEqual(events,[['reset'],['load',0]]);
    assert.deepEqual(scope(),[true,true,false]);
    events.length=0;props.dateRangeSupported=true;observe();
    assert.deepEqual(scope(),[true,true,true]);assert.deepEqual(events,[['reset'],['load',0]]);
  }
});
test('only an administrator with the settings menu receives this workspace',async()=>{
  for(const access of [null,{role:'viewer',menu_ids:['overview']},{role:'operator',menu_ids:['sites']},{role:'admin',menu_ids:['audit']},{role:'admin',menu_ids:['panel-access','panel-access']},{role:'unknown',menu_ids:['panel-access']}]){
    const {handlers,calls}=workspace(access);assert.equal(handlers.canConfigureOutbound.value,false);
    await assert.rejects(handlers.outboundNotificationsAPI.value('/notification-channels'));assert.equal(calls.length,0);
  }
  const {handlers,calls}=workspace();assert(handlers.canConfigureOutbound.value);
  assert.deepEqual(await handlers.outboundNotificationsAPI.value('/notification-channels'),{own:true});assert.equal(calls.length,1);
});
test('leaving the settings tab, changing actor, session, authorization or epoch invalidates captured requests',async()=>{
  const changes=[s=>s.accessEpoch++,s=>s.csrf.value='different-session',s=>s.csrf.value='',s=>s.user.value='other-admin',s=>s.accountChanging.value=true,s=>s.accessPlan.value={role:'admin',menu_ids:['audit']},s=>s.view.value='runtimes',s=>s.settingsTab.value='basic'];
  for(const change of changes){
    const {state,handlers,calls}=workspace();const request=handlers.outboundNotificationsAPI.value;change(state);
    await assert.rejects(request('/notification-channels','POST',{name:'must-not-submit'}));assert.equal(calls.length,0);
  }
});
test('an in-flight response cannot be adopted by another account or remounted context',async()=>{
  for(const change of [s=>s.accessEpoch++,s=>s.user.value='other-admin',s=>s.csrf.value='new-session',s=>s.view.value='sites']){
    const {state,handlers,calls}=workspace();let resolve;
    state.api=async(...args)=>{calls.push(args);return new Promise(r=>resolve=r);};
    const request=handlers.outboundNotificationsAPI.value('/notification-channels');assert.equal(calls.length,1);
    change(state);resolve({old_account_data:true});await assert.rejects(request);assert.equal(calls.length,1);
  }
});
test('daily report and file monitor open the same real notification settings with permissions',()=>{
  const manager=readFileSync(new URL('../web/src/AppModuleManager.vue',import.meta.url),'utf8');
  assert.match(manager,/@click="openOutboundSettings">配置日报推送/);
  assert.match(manager,/:enabled="installed && !installedUnknown && \['1\.4\.1', '1\.4\.2', '1\.4\.3', '1\.4\.4'\]\.includes\(installedVersion\)" :heading-supported="installedVersion==='1\.4\.4'"/);
  assert.match(manager,/@click="openOutboundSettings">配置文件监控告警/);
  const guard = manager.slice(manager.indexOf('function openOutboundSettings()'), manager.indexOf('const geoActor'));
  const invoke = new Function('visible', 'definition', 'outboundSettingsAvailable', 'installed', 'installedUnknown', 'emit',
    guard + ';return openOutboundSettings;');
  for (const [module, allowed, isInstalled, unknown, expected] of [
    ['daily-report', true, true, false, true],
    ['file-monitor', true, true, false, true],
    ['file-monitor', true, false, false, false],
    ['file-monitor', true, true, true, false],
    ['file-monitor', false, true, false, false],
    ['files-sync', true, true, false, false],
  ]) {
    const visible = {value:true};
    const events = [];
    invoke(visible, {value:{id:module}}, {value:allowed}, {value:isInstalled}, {value:unknown}, event=>events.push(event))();
    assert.deepEqual(events, expected ? ['outboundSettings'] : []);
    assert.equal(visible.value, !expected);
  }
  assert.match(source,/@outbound-settings="openOutboundSettings"/);
  for(const access of [{role:'admin',menu_ids:['panel-access']},{role:'admin',menu_ids:['audit']}]){
    const {state,handlers}=workspace(access);state.view.value='runtimes';state.settingsTab.value='basic';
    handlers.openOutboundSettings();const allowed=access.menu_ids.includes('panel-access');
    assert.equal(state.view.value,allowed?'panel-access':'runtimes');assert.equal(state.settingsTab.value,allowed?'notice':'basic');
  }
});
