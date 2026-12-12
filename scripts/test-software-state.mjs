import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import ts from '../web/node_modules/typescript/lib/typescript.js';
import {wafApplyTaskOutcome} from '../web/src/wafApplyTask.ts';
const read=name=>readFileSync(new URL('../'+name,import.meta.url),'utf8');
const transpile=source=>ts.transpileModule(source,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText;
const {softwareInstallState,uniqueSoftwareStatus}=await import('data:text/javascript;base64,'+Buffer.from(transpile(read('web/src/softwareState.ts'))).toString('base64'));
const known={id:'task-manager',installed:false,enabled:false,healthy:false};
const bad=[undefined,null,{...known,state_unknown:true},{...known,installed:true,healthy:true,state_unknown:true},{...known,state_unknown:'false'},{...known,installed:'false'},{...known,enabled:undefined},{...known,healthy:true}];
const appSource=read('web/src/App.vue'),securitySource=read('web/src/SecurityAppManager.vue');
const wafSource=read('web/src/WafWorkspace.vue');
const hardeningSource=read('web/src/HardeningWorkspace.vue');
const actual=(source,start,end,bindings,name)=>{
 const a=source.indexOf(start),b=source.indexOf(end,a);assert(a>=0&&b>a);
 return new Function('bindings','with(bindings){'+transpile(source.slice(a,b))+';return '+name+';}')(bindings);
};
test('system hardening refresh releases a completed request after fresh inspection and retains uncertain requests',async()=>{
 const entry=securitySource.match(/<HardeningWorkspace\b[^>]+\/>/)?.[0];
 assert(entry?.includes(':on-job="onJob"'),'Showing the original task must keep its hardening workspace mounted');
 const job='a'.repeat(32),other='b'.repeat(32),original={action:'configure',key:'c'.repeat(32),job};
 for(const scenario of [
  {state:'succeeded',released:true},
  {state:'running',released:false},
  {state:'succeeded',different:true,released:false},
  {state:'succeeded',invalidInspection:true,released:false},
  {state:'needs_attention',pending:{id:other,recovery_permitted:true},released:false},
  {state:'needs_attention',pending:{id:job,recovery_permitted:true},released:true},
 ]){
  const reads=[];
  const bindings={emit:()=>{},disposed:false,generation:0,jobReadbackTimer:undefined,setTimeout:()=>1,busy:{value:false},loading:{value:false},ticket:{value:original},reviewed:{value:undefined},
   profile:{value:'baseline'},view:{value:undefined},error:{value:''},validate:out=>out.valid,props:{api:async(path,method)=>{
    assert.equal(method,undefined);
    reads.push(path);
    if(path.endsWith(job))return{id:scenario.different?other:job,kind:'software_configure',state:scenario.state,error:''};
    return{valid:!scenario.invalidInspection,profile:'strict',pending:scenario.pending};
   }}};
  await actual(hardeningSource,'async function refresh()','const drift=',bindings,'refresh')();
  assert.deepEqual(reads,['/software/system-hardening/jobs/'+job,...(scenario.different||scenario.state==='running'?[]:['/software/system-hardening/inspection'])]);
  assert.equal(bindings.ticket.value,scenario.released?undefined:original);
  assert.equal(bindings.loading.value,false);
 }
});
test('hardening audit export keeps original evidence and distinguishes zero from unknown',async()=>{
 const { buildHardeningAuditExport: build } = await import('../web/src/hardeningAuditExport.ts');
 const stamp='2026-11-13T16:40:25+00:00';
 const row={id:'b'.repeat(32),sha256:'a'.repeat(64),action:'configure',state:'needs_attention',started_at:stamp,
  from_profile:'baseline',to_profile:'strict',recovery_permitted:true,detail:'original receipt',foreign_secret:'exclude'};
 const source={format:1,checked_at:stamp,installed:true,healthy:false,version:'1.1.0',profile:'strict',config_matches:false,
  originals_complete:false,detail:'real readback',retained_temporaries:2,pending:row,history:[row],
  parameters:[{key:'fs.protected_hardlinks',actual:'0',target:'1',original:'',managed:true,original_known:false,reversible:true,drift:true,detail:''},
   {key:'kernel.kptr_restrict',actual:'',target:'2',original:'0',managed:false,original_known:true,reversible:true,drift:false,detail:''}]};
 const result=build(source), report=JSON.parse(result.text);
 assert.equal(result.filename,'yunzhan-hardening-2026-11-13T164025Z.json');
 assert.equal(report.checked_at,stamp);assert.equal(report.parameters[0].actual,'0');assert.equal(report.parameters[0].original,null);
 assert.equal(report.parameters[1].actual,null);assert.equal(report.parameters[1].original,'0');assert.equal(report.parameters[1].target,null);
 assert.equal(report.pending.id,row.id);assert.equal(report.history[0].sha256,row.sha256);assert.equal(report.pending.finished_at,null);
 assert(!result.text.includes('foreign_secret'));assert.throws(()=>build({...source,checked_at:'unknown'}),/无法核对/);
});

test('missing, untrusted and malformed records stay unknown; known absence and legacy flags stay distinct',()=>{
 for(const row of bad)assert.equal(softwareInstallState(row),'unknown');
 assert.equal(softwareInstallState(known),'absent');
 assert.equal(softwareInstallState({...known,state_unknown:false}),'absent');
 assert.equal(softwareInstallState({...known,installed:true}),'installed');
 const trusted={...known,installed:true,healthy:true};
 assert.equal(uniqueSoftwareStatus([],known.id),undefined);
 assert.equal(uniqueSoftwareStatus([trusted,trusted],known.id),undefined);
 assert.equal(uniqueSoftwareStatus([trusted,{...known,id:'other'}],known.id),trusted);
 assert.equal(softwareInstallState(uniqueSoftwareStatus([trusted,{...trusted,state_unknown:true}],known.id)),'unknown');
});
test('actual fallback filter does not classify unknown or duplicate status as installed or installable',()=>{
 for(const rows of [[],[{...known,state_unknown:true}],[{...known,installed:true,healthy:true,state_unknown:true}],[known,known]]){
  const softwareApps={value:{catalog:[{id:known.id,name:'任务管理器',family:'module',category:'tools',description:'',capabilities:[]}],status:rows}};
  const bindings={computed:fn=>fn(),appRegistry:{value:{catalog:{apps:[]}}},storeSearch:{value:''},storeCategory:{value:'all'},storeStatus:{value:'all'},storeSort:{value:'name'},normalizeStoreSearch:s=>s,softwareApps,softwareStatus:id=>uniqueSoftwareStatus(softwareApps.value.status,id),softwareInstallState,softwareState:id=>softwareInstallState(uniqueSoftwareStatus(softwareApps.value.status,id))};
  const filter=()=>actual(appSource,'const filteredSoftwareApps = computed(','const registryStatus =',bindings,'filteredSoftwareApps');
  assert.equal(filter().length,1);
  for(const selection of ['installed','installable']){bindings.storeStatus.value=selection;assert.equal(filter().length,0);}
 }
});
test('actual shared install dispatch rejects unknown before offline or signed registry POST',async()=>{
 for(const row of bad){
  let requests=0;
  const bindings={softwareApps:{value:{catalog:[{id:known.id,family:'module'}]}},softwareManagerKind:()=> 'module',softwareState:()=>softwareInstallState(row),api:()=>{requests++;throw Error('unexpected POST');}};
  const queue=actual(appSource,'async function queueSoftwareInstall(','const filteredSoftwareApps =',bindings,'queueSoftwareInstall');
  await assert.rejects(queue(known.id,{}),/安装状态尚未核对/);assert.equal(requests,0);
 }
});
test('actual unknown install entry only opens read-only manager; security actions cannot confirm or dispatch',async()=>{
 let opened=0,warnings=0;
 const bindings={softwareState:()=> 'unknown',ElMessage:{warning:()=>warnings++},openSoftwareApp:()=>opened++};
 const entry=actual(appSource,'function installSoftwareApp(','async function queueSoftwareInstall(',bindings,'installSoftwareApp');
 entry({id:known.id});assert.equal(opened,1);assert.equal(warnings,1);
 for(const action of ['install','configure','uninstall']){
  const scope={selected:{value:{id:'system-hardening'}},isSecuritySoftware:()=>true,busy:{value:false},stateKnown:{value:false},ElMessage:{warning:()=>warnings++},ElMessageBox:{confirm:()=>assert.fail('unknown confirmation')},props:{onInstall:()=>assert.fail('unknown install'),api:()=>assert.fail('unknown action')}};
  await actual(securitySource,'async function queue(','async function install(',scope,'queue')(action);assert.equal(scope.busy.value,false);
 }
 for(const row of bad){
  let shown=0;
  const scope={stateKnown:{value:false},hasDedicatedWorkspace:{value:true},isSecuritySoftware:()=>true,show:()=>shown++,softwareInstallState,ElMessageBox:{confirm:()=>assert.fail('unknown confirmation')},queue:()=>assert.fail('unknown queue')};
  await actual(securitySource,'async function install(','defineExpose(',scope,'install')({id:'system-hardening'},row);assert.equal(shown,1);
 }
});
test('store and security dialog expose unknown separately and keep destructive controls disabled',()=>{
 assert(appSource.includes("softwareState(app.id) === 'unknown' ? '状态待核对'"));
 assert(appSource.includes("softwareState(app.id) === 'unknown' ? '核对状态'"));
 assert(appSource.includes('uniqueSoftwareStatus(softwareApps.value.status, id)'));
 assert(securitySource.includes('不能据此认定未安装'));
 assert(securitySource.includes('v-if="!hasDedicatedWorkspace && stateKnown"'));assert(securitySource.includes('if (!stateKnown.value || hasDedicatedWorkspace.value) return;'));
 assert(securitySource.includes('v-if="installed" type="danger"'));
});
test('firewall paging and export stay within the actual returned time and filter receipt',async()=>{
 const {wafDraft,wafReportScope,wafReportSearch}=await import('../web/src/wafReportScope.ts');
 const filters={site_id:'a'.repeat(32),ip:' 192.0.2.2 ',rule:'cc',action:'observe',keyword:' /foo '};
 const draft=wafDraft(filters);
 assert.equal(draft.ip,'192.0.2.2');
 const from='2026-11-12T15:04:09Z',to='2026-11-13T15:04:09Z';
 const response={from,to,filters:draft,page:1,limit:50,total:60,scanned:80,blocked:0,observed:60,sources:1,partial:true,events:Array(50).fill({})};
 const window=wafReportScope(response,draft,1,50);
 assert.deepEqual(window,{from,to});
 const query=new URLSearchParams(wafReportSearch(draft,2,50,window));
 assert.equal(query.get('from'),from);assert.equal(query.get('to'),to);assert.equal(query.get('ip'),draft.ip);assert.equal(query.get('keyword'),'/foo');
 assert.deepEqual(wafReportScope({...response,page:2,events:Array(10).fill({})},draft,2,50,window),window);
 assert.deepEqual(wafReportScope({...response,limit:5000,events:Array(60).fill({})},draft,1,5000,window),window);
 for(const reply of [{...response,filters:{...draft,keyword:'/changed'}},{...response,filters:{...draft,keyword:undefined}},{...response,filters:{...draft,site_id:'b'.repeat(32)}},{...response,to:'2026-11-13T15:04:10Z'},{...response,observed:0},{...response,limit:5000},{...response,events:[]}]){
  assert.equal(wafReportScope(reply,draft,1,50,window),undefined);
 }
 const explicit=wafDraft(filters,[new Date('2026-11-12T15:04:09.120Z'),new Date('2026-11-13T15:04:09.123Z')]);
 assert.equal(explicit.from,from);assert.equal(explicit.to,to);
 assert.throws(()=>wafDraft(filters,[new Date(to),new Date(from)]),/开始时间/);
});
test('actual WAF config load refuses unknown health and saved data without starting other reads or dropping original ticket',async()=>{
 for(const row of bad){
  let reads=0;
  const ticket={job:'a'.repeat(32),key:'b'.repeat(32),kind:'software_configure',settings:{original:true}};
  const bindings={engine:'nginx-waf',status:{value:{...known,installed:true,healthy:true}},implementation:{value:''},cfg:{value:{old:true}},applied:{value:{old:true}},defaults:{value:{}},saved:{value:'old green'},error:{value:''},pendingApply:{value:ticket},endpoint:part=>'/software/nginx-waf/'+part,clone:v=>structuredClone(v),props:{api:async(path,method)=>{assert.equal(path,'/software/nginx-waf/config');assert.equal(method,undefined);reads++;return{status:row,settings:{untrusted:true},defaults:{untrusted:true},implementation_version:'fixture'};}}};
  bindings.installState={get value(){return softwareInstallState(bindings.status.value);}};
  const load=actual(wafSource,'async function loadConfig()','function reportURL(',bindings,'loadConfig');
  assert.equal(await load(),false);assert.equal(reads,1);assert.equal(bindings.cfg.value,undefined);assert.equal(bindings.applied.value,undefined);assert.equal(bindings.saved.value,'');assert.equal(bindings.pendingApply.value,ticket);assert.match(bindings.error.value,/不能据此认定未安装/);
 }
});
test('actual WAF apply preview and engine build are guarded before any POST when install state is unknown',async()=>{
 for(const [name,start,end] of [['apply','async function apply()','function discard()'],['validate','async function validate()','async function showPreview('],['buildEngine','async function buildEngine()','async function stopEngine(']]){
  const bindings={disposed:false,cfg:{value:{}},busy:{value:false},installState:{value:'unknown'},error:{value:''},props:{api:()=>assert.fail('unknown WAF POST'),onInstall:()=>assert.fail('unknown WAF install')}};
  const fn=actual(wafSource,start,end,bindings,name);
  if(name==='validate')await assert.rejects(fn(),/安装状态尚未核对/);else await fn();
  assert.equal(bindings.busy.value,false);
 }
});
test('actual failed WAF config read invalidates current health and green statement without losing original ticket',async()=>{
 const ticket={job:'a'.repeat(32)},bindings={status:{value:{...known,installed:true,healthy:true}},saved:{value:'old green'},pendingApply:{value:ticket},endpoint:()=>'/software/nginx-waf/config',props:{api:async()=>{throw Error('actual config read unavailable');}}};
 await assert.rejects(actual(wafSource,'async function loadConfig()','function reportURL(',bindings,'loadConfig')(),/config read unavailable/);
 assert.equal(softwareInstallState(bindings.status.value),'unknown');assert.equal(bindings.saved.value,'');assert.equal(bindings.pendingApply.value,ticket);
});
test('actual unknown WAF original-task recheck reads once and retains exact ticket without preview POST retry or green result',async()=>{
 for(const state of ['running','succeeded','failed']){
  const engine='nginx-waf',ticket={job:'a'.repeat(32),key:'b'.repeat(32),kind:'software_configure',settings:{original:true}};
  let reads=0;
  const bindings={disposed:false,busy:{value:false},saved:{value:'old green'},error:{value:''},pendingApply:{value:ticket},installState:{value:'unknown'},engine,endpoint:part=>'/software/'+engine+'/'+part,wafApplyTaskOutcome,props:{api:async(path,method,body,key)=>{assert.equal(path,'/software/nginx-waf/jobs/'+ticket.job);assert.equal(method,undefined);assert.equal(body,undefined);assert.equal(key,undefined);reads++;return{id:ticket.job,target_id:engine,kind:ticket.kind,state,error:state==='failed'?'actual failure':''};}}};
  await actual(wafSource,'async function recheckUnknownOriginal()','async function apply()',bindings,'recheckUnknownOriginal')();
  assert.equal(reads,1);assert.equal(bindings.pendingApply.value,ticket);assert.equal(bindings.saved.value,'');assert.equal(bindings.busy.value,false);assert.match(bindings.error.value,/原请求保留/);
 }
 assert(wafSource.includes("<template v-if=\"cfg && installState !== 'unknown'\">"));
 assert(wafSource.includes('只读核对原任务'));
 assert(wafSource.includes("v-if=\"installState === 'installed' && status && !status.healthy\""));
});

test('WAF event shortcuts use the panel calendar and keep the exact query range', async () => {
 const {wafDraft,wafReportSearch,wafReportPeriod}=await import('../web/src/wafReportScope.ts');
 const filters={site_id:'a'.repeat(32),ip:'',rule:'',action:'block',keyword:'qa-pinned-path'};
 const now=new Date('2026-11-12T17:04:09.120Z');
 const today=wafDraft(filters,wafReportPeriod('today','Asia/Shanghai',now));
 assert.equal(today.from,'2026-11-12T16:00:00Z');
 assert.equal(today.to,'2026-11-12T17:04:09Z');
 const yesterday=wafDraft(filters,wafReportPeriod('yesterday','America/New_York',new Date('2026-03-09T11:30:00Z')));
 assert.equal(yesterday.from,'2026-03-08T05:00:00Z');
 assert.equal(yesterday.to,'2026-03-09T03:59:59Z');
 const recent=wafDraft(filters,wafReportPeriod('last-24-hours','Asia/Shanghai',now));
 assert.equal(Date.parse(recent.to)-Date.parse(recent.from),86400000);
 const midnight=wafDraft(filters,wafReportPeriod('today','Asia/Shanghai',new Date('2026-11-12T16:00:00Z')));
 assert.equal(midnight.to,'2026-11-12T16:00:01Z');
 const query=new URLSearchParams(wafReportSearch(yesterday,1,50));
 for (const key of ['from','to','site_id','keyword','action']) assert.equal(query.get(key),yesterday[key]);
});
