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
const qaKey='m715-constructed-server',requestKey='panel::site-create:v1:admin';
const saved=JSON.parse(sessionStorage.getItem(qaKey)||'{"posts":[],"jobs":[],"sites":[],"lost":false}');
let storageFail=false;
const originalSet=Storage.prototype.setItem;Storage.prototype.setItem=function(k:string,v:string){if(this===sessionStorage&&k===requestKey&&storageFail)throw new DOMException('constructed quota','QuotaExceededError');return originalSet.call(this,k,v)};
const update=()=>{sessionStorage.setItem(qaKey,JSON.stringify(saved));const output=document.querySelector('[data-qa-summary]');if(output)output.textContent=JSON.stringify(saved,null,2)};
const values:Record<string,unknown>={
 '/bootstrap':{initialized:true},'/me':{username:'admin',csrf:'local-reference-only',role:'admin',menu_ids:[...menuPermissionIDs]},
 '/overview':{hostname:'reference-fixture',os:'Debian GNU/Linux 12',arch:'amd64',cpu_cores:4,cpu_percent:12,memory_percent:36,memory_used:5.8e9,memory_total:16e9,disk_percent:28,disk_used:56.3e9,disk_total:200e9,network_rx:0,network_tx:0,uptime_seconds:uptimeValue,load:'0.48 0.32 0.28',nginx_active:true,sampled_at:stamp,counts:{sites:0,running_sites:0,pending_jobs:0,attention_jobs:0}},
 '/sites':[], '/sites/traffic':{days:[],sites:[],partial:false,updated_at:stamp},'/certificates':[], '/jobs':[], '/audit':[],
 '/notifications':{notifications:[],unread:3},'/runtimes':{installed:[],catalog:[],retired:[]},'/software':{catalog:[],status:[]},
 '/app-registry':{catalog:{schema_version:1,generated_at:stamp,repository:'local-visual-fixture',apps:[]},status:[],source:{source:'constructed',stale:false}},
 '/databases':{databases:[],servers:[],backups:[],actual:{servers:[]}},'/databases/metrics':{metrics:[]},'/databases/connections':{connections:[]},'/databases/connections/history':{samples:[]},'/databases/backup-jobs':[], '/databases/accounts':[], '/databases/imports':[], '/redis/instances':{instances:[]},
};
window.fetch=async(input,init)=>{
 const url=new URL(typeof input==='string'?input:input instanceof URL?input.href:input.url,location.href);
 if(!url.pathname.includes('/api/'))return nativeFetch(input,init);
 const path=url.pathname.slice(url.pathname.indexOf('/api/')+4),method=init?.method||'GET';calls.push({path,method});
 if(path==='/sites'&&method==='POST'){const body=JSON.parse(String(init?.body)),key=new Headers(init?.headers).get('Idempotency-Key');saved.posts.push({key,body});const old=saved.jobs.find((j:any)=>j.request_key===key);if(old){update();return new Response(JSON.stringify({job_id:old.id}),{status:202,headers:{'Content-Type':'application/json'}})}
 if(saved.sites.some((s:any)=>s.slug===body.slug)){update();return new Response(JSON.stringify({error:'站点标识或域名已存在'}),{status:409,headers:{'Content-Type':'application/json'}})}
 const job={id:String(saved.jobs.length+1).padStart(32,'a'),site_id:String(saved.jobs.length+1).padStart(32,'b'),site_name:body.name,kind:'create_site',state:'queued',steps:[],created_at:stamp,updated_at:stamp,request_key:key};saved.jobs.push(job);saved.sites.push({id:job.site_id,name:body.name,slug:body.slug,domain:body.domain||body.slug+'.localhost',status:'provisioning',php_version_id:body.php_version_id,runtime_instance_id:'',settings_revision:1,settings:{domains:[body.domain||body.slug+'.localhost']},created_at:stamp});update();if(!saved.lost){saved.lost=true;update();throw new TypeError('构造：任务登记后回应丢失')}return new Response(JSON.stringify({job_id:job.id}),{status:202,headers:{'Content-Type':'application/json'}});
 }
 if(method==='GET'&&path==='/sites')return new Response(JSON.stringify(saved.sites),{headers:{'Content-Type':'application/json'}});
 if(method==='GET'&&path==='/jobs')return new Response(JSON.stringify(saved.jobs),{headers:{'Content-Type':'application/json'}});
 if(method==='GET'&&path==='/jobs/'+'a'.repeat(32))return new Response(JSON.stringify(saved.jobs[0]),{headers:{'Content-Type':'application/json'}});
 if(method==='GET'&&path==='/runtimes')return new Response(JSON.stringify({installed:[{id:'php-8.5.10',family:'php',version:'8.5.10',status:'installed'}],catalog:[]}),{headers:{'Content-Type':'application/json'}});
 if(method==='GET'&&path in values)return new Response(JSON.stringify(values[path]),{headers:{'Content-Type':'application/json'}});
 if(method==='POST'&&path==='/session/activity')return new Response('{"ok":true}',{headers:{'Content-Type':'application/json'}});
 return new Response(JSON.stringify({error:'构造框架拒绝未知请求 '+method+' '+path}),{status:405,headers:{'Content-Type':'application/json'}});
};
createApp(App).use(ElementPlus,{locale:zhCn}).mount('#app');
const control=document.createElement('aside');control.setAttribute('aria-label','参考框架构造说明');control.style.cssText='position:relative;margin:24px 16px;padding:12px;overflow-wrap:anywhere';control.textContent='仅本地构造数据与真实App，用于框架排版，不是安装版或真实服务。';
const palette=document.createElement('div');palette.style.cssText='display:flex;gap:8px;flex-wrap:wrap;margin-top:12px';
for(const color of ['#ff0000','#00ff00','#0000ff','#08ad5b','#172833','#f2f5f8','#ffffff','#000000']){const swatch=document.createElement('div');swatch.dataset.calibration=color;swatch.style.cssText=`width:80px;height:40px;background:${color}`;palette.append(swatch);}control.append(palette);document.body.append(control);
Object.defineProperty(window,'panelReferenceCalls',{get:()=>structuredClone(calls)});

const qa=document.createElement('section');qa.setAttribute('aria-label','M715构造故障控制');qa.style.cssText='margin:20px;padding:12px;overflow-wrap:anywhere';
qa.textContent='只使用构造API，未连接Core、Root或实际账户；回应丢失为fetch异常，不是真实TCP故障。';
for(const [label,action] of [['清空本用例构造记录',()=>{saved.posts=[];saved.jobs=[];saved.sites=[];saved.lost=false;sessionStorage.removeItem(qaKey);sessionStorage.removeItem(requestKey);location.reload()}],['模拟记录写入失败',()=>{storageFail=true;const mark=document.querySelector('[data-storage-fault]');if(mark)mark.textContent='存储故障已启用'}],['恢复记录写入',()=>{storageFail=false;const mark=document.querySelector('[data-storage-fault]');if(mark)mark.textContent='存储故障已关闭'}],['放入损坏的原记录',()=>{sessionStorage.setItem(requestKey,'{bad');location.reload()}]] as const){const b=document.createElement('button');b.textContent=label;b.onclick=action;qa.append(b)}
const out=document.createElement('pre');out.dataset.qaSummary='';out.style.cssText='white-space:pre-wrap';qa.append(out);document.body.append(qa);update();

const fault=document.createElement('p');fault.dataset.storageFault='';fault.textContent='存储故障已关闭';qa.append(fault);
