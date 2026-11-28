import {createApp} from 'vue';
import ElementPlus from 'element-plus';
import zhCn from 'element-plus/es/locale/lang/zh-cn';
import 'element-plus/dist/index.css';
import 'element-plus/theme-chalk/dark/css-vars.css';
import '../../src/style.css';
import App from '../../src/App.vue';
import {menuPermissionIDs} from '../../src/menuPermissions';
// Development-only complete App, all /api/ requests are constructed locally.
// No Core, Root, production account, script, backup or cancellation is invoked.
const nativeFetch=window.fetch.bind(window),stamp='2026-11-27T10:24:15+08:00',now=Math.floor(Date.now()/1000);
const qaKey='m726-constructed-schedule-server',requestKey='panel::schedule-run:v1:admin';
const saved=JSON.parse(sessionStorage.getItem(qaKey)||'{"posts":[],"runs":[],"reads":[],"lost":false,"changed":false,"deleted":false,"progressFail":false}');
let storageFail=false,preDrift=false,deferRead=false;const pendingReads:(()=>void)[]=[];
const originalSet=Storage.prototype.setItem;
Storage.prototype.setItem=function(k:string,v:string){if(this===sessionStorage&&k===requestKey&&storageFail)throw new DOMException('constructed storage failure','QuotaExceededError');return originalSet.call(this,k,v)};
const plan={id:'b'.repeat(32),name:saved.changed?'后来修改的计划':'每日网站备份',kind:'site_backup',target_id:'c'.repeat(32),target_name:saved.changed?'later.example.test':'original.example.test',timezone:'Asia/Shanghai',schedule_type:'daily',minute:0,hour:3,weekday:0,day_of_month:0,retention_count:10,enabled:true,revision:saved.changed?4:3,next_run_at:now+86400,created_at:stamp,updated_at:stamp};
const update=()=>{sessionStorage.setItem(qaKey,JSON.stringify(saved));const output=document.querySelector('[data-qa-summary]');if(output)output.textContent=JSON.stringify({...saved,storageFail,preDrift,pendingReads:pendingReads.length},null,2)};
const values:Record<string,unknown>={
 '/bootstrap':{initialized:true},'/me':{username:'admin',csrf:'local-reference-only',role:'admin',menu_ids:[...menuPermissionIDs]},
 '/overview':{hostname:'reference-fixture',os:'Debian GNU/Linux 12',arch:'amd64',cpu_cores:4,cpu_percent:12,memory_percent:36,memory_used:5.8e9,memory_total:16e9,disk_percent:28,disk_used:56.3e9,disk_total:200e9,network_rx:0,network_tx:0,uptime_seconds:28*86400+6*3600+23*60,load:'0.48 0.32 0.28',nginx_active:true,sampled_at:stamp,counts:{sites:0,running_sites:0,pending_jobs:0,attention_jobs:0}},
 '/sites':[], '/sites/traffic':{days:[],sites:[],partial:false,updated_at:stamp},'/certificates':[], '/jobs':[], '/audit':[],
 '/notifications':{notifications:[],unread:0},'/runtimes':{installed:[],catalog:[],retired:[]},'/software':{catalog:[],status:[]},
 '/app-registry':{catalog:{schema_version:1,generated_at:stamp,repository:'constructed',apps:[]},status:[],source:{source:'constructed',stale:false}},
 '/databases':{databases:[],servers:[],backups:[],actual:{servers:[]}},'/databases/metrics':{metrics:[]},'/databases/connections':{connections:[]},'/databases/connections/history':{samples:[]},'/databases/backup-jobs':[], '/databases/accounts':[], '/databases/imports':[], '/redis/instances':{instances:[]},
 '/backups/remotes':{remotes:[]},'/mariadb/databases':{databases:[]},'/mariadb/instances':{instances:[]},
};
const reply=(value:unknown,status=200)=>new Response(JSON.stringify(value),{status,headers:{'Content-Type':'application/json'}});
window.fetch=async(input,init)=>{
 const url=new URL(typeof input==='string'?input:input instanceof URL?input.href:input.url,location.href);
 if(!url.pathname.includes('/api/'))return nativeFetch(input,init);
 const path=url.pathname.slice(url.pathname.indexOf('/api/')+4),method=init?.method||'GET';
 if(method==='POST'&&path===`/schedules/${plan.id}/run`){
  const body=JSON.parse(String(init?.body)),key=new Headers(init?.headers).get('Idempotency-Key');saved.posts.push({path,key,body});
  const old=saved.runs.find((r:any)=>r.key===key);if(old){update();return reply(old.value,202)}
  if(preDrift){saved.changed=true;plan.revision=4;plan.name='后来修改的计划';plan.target_name='later.example.test'}
  if(!key||body.expected_revision!==plan.revision||saved.deleted){update();return reply({error:'计划已修改或删除，请刷新核对'},409)}
  const value={id:(saved.runs.length+1).toString(16).padStart(32,'0'),schedule_id:plan.id,schedule_name:plan.name,trigger:'manual',state:'queued',scheduled_for:now,created_at:stamp,job_id:'d'.repeat(32),log:'仅构造运行，未执行真实备份'};
  saved.runs.push({key,value});update();if(!saved.lost){saved.lost=true;update();throw new TypeError('构造：已登记后回复断开')};return reply(value,202);
 }
 if(method==='GET'){
  if(path==='/schedules')return reply({schedules:saved.deleted?[]:[plan],latest_runs:saved.deleted?{}:{[plan.id]:saved.runs.at(-1)?.value||null}});
  if(path==='/schedules/runs'){return reply({runs:saved.runs.map((r:any)=>r.value).reverse(),order:'submission_desc'})}
  if(path===`/schedules/${plan.id}/runs`)return reply({runs:saved.runs.map((r:any)=>r.value).reverse(),order:'submission_desc'});
  if(path.startsWith('/schedules/runs/detail/')){
   saved.reads.push(path);update();const value=saved.runs.find((r:any)=>path==='/schedules/runs/detail/'+r.value.id)?.value;
   if(deferRead){deferRead=false;const snapshot=structuredClone(value);return new Promise<Response>(resolve=>{pendingReads.push(()=>resolve(reply(snapshot)));update()})}
   return saved.progressFail?reply({error:'构造：原运行进度503'},503):value?reply(value):reply({error:'原运行不存在'},404);
  }
  if(path==='/schedules/statistics')return reply({period:url.searchParams.get('period'),timezone:url.searchParams.get('timezone'),from:now-7*86400,to_exclusive:now+1,as_of:now,total:saved.runs.filter((r:any)=>r.value.state==='failed').length,succeeded:0,failed:saved.runs.filter((r:any)=>r.value.state==='failed').length,skipped:0,today_started:0,failed_last_7_days:0});
  if(path.startsWith('/jobs/'))return reply({id:'d'.repeat(32),kind:'site_backup',state:'failed',steps:[],error:'构造关联任务失败',payload:'{}',created_at:stamp,updated_at:stamp});
  if(path in values)return reply(values[path]);
 }
 if(method==='POST'&&path==='/session/activity')return reply({ok:true});
 return reply({error:'构造框架拒绝未知请求 '+method+' '+path},405);
};
createApp(App).use(ElementPlus,{locale:zhCn}).mount('#app');
const qa=document.createElement('section');qa.setAttribute('aria-label','M726构造故障控制');qa.style.cssText='margin:20px;padding:12px;overflow-wrap:anywhere;position:relative;z-index:3000;background:white';qa.textContent='完整App/构造API；无实际登录、备份或脚本。';
const controls:[string,()=>void][]=[
 ['清空本用例构造记录',()=>{storageFail=false;sessionStorage.removeItem(qaKey);sessionStorage.removeItem(requestKey);location.reload()}],
 ['模拟登记后修改删除和失败',()=>{saved.changed=true;saved.deleted=true;plan.revision=4;plan.name='后来修改的计划';plan.target_name='later.example.test';saved.progressFail=true;for(const r of saved.runs){r.value.state='failed';r.value.error='原运行实际失败（构造）';r.value.finished_at=now+1}update()}],
 ['模拟提交前计划变化',()=>{preDrift=true;update()}],['模拟记录写入失败',()=>{storageFail=true;update()}],['恢复记录写入',()=>{storageFail=false;update()}],
 ['模拟进度读取失败',()=>{saved.progressFail=true;update()}],['恢复进度读取',()=>{saved.progressFail=false;update()}],
 ['延迟下次原运行读取',()=>{deferRead=true;update()}],['返回延迟读取',()=>{pendingReads.shift()?.();update()}],
 ['放入损坏的原记录',()=>{storageFail=false;sessionStorage.setItem(requestKey,'{bad');location.reload()}],
];
for(const [label,action] of controls){const b=document.createElement('button');b.textContent=label;b.onclick=action;qa.append(b)}
const out=document.createElement('pre');out.dataset.qaSummary='';out.style.cssText='white-space:pre-wrap;max-width:100%';qa.append(out);document.body.append(qa);update();
