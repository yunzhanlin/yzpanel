import {createApp} from 'vue';
import ElementPlus from 'element-plus';
import zhCn from 'element-plus/es/locale/lang/zh-cn';
import 'element-plus/dist/index.css';
import 'element-plus/theme-chalk/dark/css-vars.css';
import '../../src/style.css';
import App from '../../src/App.vue';
import {menuPermissionIDs} from '../../src/menuPermissions';
// Development-only full App. All API replies are constructed; never uses Core,
// Root, credentials or production databases. Not a production entry point.
const nativeFetch=window.fetch.bind(window),stamp='2024-06-12T10:24:15+08:00';
const uptimeMode=new URL(location.href).searchParams.get('uptime')||'fractional';
const uptimeValue=uptimeMode==='zero'?0:uptimeMode==='invalid'?'unavailable':28*86400+6*3600+23*60+0.75;
const calls:{method:string;path:string;key?:string;body?:unknown}[]=[];


const qaKey='m722-constructed-acme-server',requestKey='panel::acme-order:v1:admin';
const saved=JSON.parse(sessionStorage.getItem(qaKey)||'{"posts":[],"jobs":[],"lost":false,"changed":false}');
let storageFail=false,progressFail=false,domainDrift=false,caFail=false;
const originalSet=Storage.prototype.setItem;
Storage.prototype.setItem=function(k:string,v:string){if(this===sessionStorage&&k===requestKey&&storageFail)throw new DOMException('constructed storage failure','QuotaExceededError');return originalSet.call(this,k,v)};
const site={id:'b'.repeat(32),name:'证书验收网站',domain:saved.changed?'changed.example.test':'ssl.example.test',status:'running',path:'/srv/constructed',php:'',revision:1,created_at:stamp,settings:{domains:['www.ssl.example.test'],public_ingress:false,tls:{}}};
const provider={id:'pebble',name:'构造本地测试 CA',directory:'https://ca.example.test/directory',test:true,terms:''};
const update=()=>{sessionStorage.setItem(qaKey,JSON.stringify(saved));const output=document.querySelector('[data-qa-summary]');if(output)output.textContent=JSON.stringify({...saved,storageFail,progressFail,domainDrift,caFail},null,2)};
const values:Record<string,unknown>={
 '/bootstrap':{initialized:true},'/me':{username:'admin',csrf:'local-reference-only',role:'admin',menu_ids:[...menuPermissionIDs]},
 '/overview':{hostname:'reference-fixture',os:'Debian GNU/Linux 12',arch:'amd64',cpu_cores:4,cpu_percent:12,memory_percent:36,memory_used:5.8e9,memory_total:16e9,disk_percent:28,disk_used:56.3e9,disk_total:200e9,network_rx:0,network_tx:0,uptime_seconds:uptimeValue,load:'0.48 0.32 0.28',nginx_active:true,sampled_at:stamp,counts:{sites:0,running_sites:0,pending_jobs:0,attention_jobs:0}},
 '/sites':[site], '/sites/traffic':{days:[],sites:[],partial:false,updated_at:stamp},'/certificates':[], '/jobs':[], '/audit':[],
 '/notifications':{notifications:[],unread:3},'/runtimes':{installed:[],catalog:[],retired:[]},'/software':{catalog:[],status:[]},
 '/app-registry':{catalog:{schema_version:1,generated_at:stamp,repository:'local-visual-fixture',apps:[]},status:[],source:{source:'constructed',stale:false}},
 '/databases':{databases:[],servers:[],backups:[],actual:{servers:[]}},'/databases/metrics':{metrics:[]},'/databases/connections':{connections:[]},'/databases/connections/history':{samples:[]},'/databases/backup-jobs':[], '/databases/accounts':[], '/databases/imports':[], '/redis/instances':{instances:[]},
};

const reply=(value:unknown,status=200)=>new Response(JSON.stringify(value),{status,headers:{'Content-Type':'application/json'}});
window.fetch=async(input,init)=>{
 const url=new URL(typeof input==='string'?input:input instanceof URL?input.href:input.url,location.href);
 if(!url.pathname.includes('/api/'))return nativeFetch(input,init);
 const path=url.pathname.slice(url.pathname.indexOf('/api/')+4),method=init?.method||'GET';calls.push({path,method});
 if(method==='POST'&&path==='/acme/orders'){
  const body=JSON.parse(String(init?.body)),key=new Headers(init?.headers).get('Idempotency-Key');saved.posts.push({path,key,body});
  const original=saved.jobs.find((j:any)=>j.request_key===key);if(original){update();return reply({job_id:original.id},202)}
  if(domainDrift){saved.changed=true;site.domain='changed.example.test'}
  const domains=[site.domain,...site.settings.domains].sort();
  if(JSON.stringify(body.expected_domains)!==JSON.stringify(domains)){update();return reply({error:'网站域名已变化，请重新确认申请域名'},409)}
  if(caFail){update();return reply({error:'构造 CA 元数据暂不可读取'},503)}
  if(body.accept_terms!==true||body.terms_url!==provider.terms){update();return reply({error:'请确认当前条款'},409)}
  const id=(saved.jobs.length+1).toString(16).padStart(32,'0');
  const job={id,site_id:body.site_id,site_name:'证书验收网站',kind:'acme_certificate',state:'queued',steps:[],error:'',payload:'{}',created_at:stamp,updated_at:stamp,request_key:key};saved.jobs.push(job);update();
  if(!saved.lost){saved.lost=true;update();throw new TypeError('构造：证书订单登记后回复断开')}
  return reply({job_id:id},202);
 }
 if(method==='GET'&&path==='/acme/providers')return caFail?reply({error:'构造 CA 元数据暂不可读取'},503):reply([provider]);
 if(method==='GET'&&path==='/acme/providers/pebble')return caFail?reply({error:'构造 CA 元数据暂不可读取'},503):reply(provider);
 if(method==='GET'&&(path==='/acme/accounts'||path==='/acme/renewals'))return reply([]);
 if(method==='GET'&&path==='/sites')return reply([site]);
 if(method==='GET'&&(path==='/jobs'||path.startsWith('/jobs/'))){if(progressFail&&saved.jobs.length)return reply({error:'构造：仅任务进度读取失败'},503);return reply(path==='/jobs'?saved.jobs:saved.jobs.find((j:any)=>path==='/jobs/'+j.id))}
 if(method==='GET'&&path in values)return reply(values[path]);
 if(method==='POST'&&path==='/session/activity')return reply({ok:true});
 return reply({error:'构造框架拒绝未知请求 '+method+' '+path},405);
};
createApp(App).use(ElementPlus,{locale:zhCn}).mount('#app');
const qa=document.createElement('section');qa.setAttribute('aria-label','M722构造故障控制');qa.style.cssText='margin:20px;padding:12px;overflow-wrap:anywhere;position:relative;z-index:3000;background:white';qa.textContent='仅真实App和构造API，未连接实际账户、Core、Root或CA；不存在真实服务条款同意。';
const controls:[string,()=>void][]=[['清空本用例构造记录',()=>{storageFail=false;sessionStorage.removeItem(qaKey);sessionStorage.removeItem(requestKey);location.reload()}],['模拟记录写入失败',()=>{storageFail=true;update()}],['恢复记录写入',()=>{storageFail=false;update()}],['模拟任务进度读取失败',()=>{progressFail=true;update()}],['恢复任务进度读取',()=>{progressFail=false;update()}],['模拟提交前域名变化',()=>{domainDrift=true;update()}],['模拟登记后域名变化和CA不可读',()=>{saved.changed=true;site.domain='changed.example.test';caFail=true;update()}],['放入损坏的原记录',()=>{storageFail=false;sessionStorage.setItem(requestKey,'{bad');location.reload()}]];
for(const [label,action] of controls){const b=document.createElement('button');b.textContent=label;b.onclick=action;qa.append(b)}
const out=document.createElement('pre');out.dataset.qaSummary='';out.style.cssText='white-space:pre-wrap;max-width:100%';qa.append(out);document.body.append(qa);update();
