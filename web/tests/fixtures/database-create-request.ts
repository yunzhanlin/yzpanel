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

const qaKey='m720-constructed-database-server',requestKey='panel::database-create:v1:admin';
const saved=JSON.parse(sessionStorage.getItem(qaKey)||'{"posts":[],"jobs":[],"servers":[],"databases":[],"lost":{}}');
let storageFail=false,progressFail=false;
const originalSet=Storage.prototype.setItem;
Storage.prototype.setItem=function(k:string,v:string){if(this===sessionStorage&&k===requestKey&&storageFail)throw new DOMException('constructed storage failure','QuotaExceededError');return originalSet.call(this,k,v)};
const baseServers=[{id:'b'.repeat(32),name:'兼容8.0实例',release_id:'mysql-8.0.46',port:13306,status:'running',created_at:stamp},{id:'c'.repeat(32),name:'主8.4实例',release_id:'mysql-8.4.11',port:13307,status:'running',created_at:stamp}];
const update=()=>{sessionStorage.setItem(qaKey,JSON.stringify(saved));const output=document.querySelector('[data-qa-summary]');if(output)output.textContent=JSON.stringify({...saved,storageFail,progressFail},null,2)};
const values:Record<string,unknown>={
 '/bootstrap':{initialized:true},'/me':{username:'admin',csrf:'local-reference-only',role:'admin',menu_ids:[...menuPermissionIDs]},
 '/overview':{hostname:'reference-fixture',os:'Debian GNU/Linux 12',arch:'amd64',cpu_cores:4,cpu_percent:12,memory_percent:36,memory_used:5.8e9,memory_total:16e9,disk_percent:28,disk_used:56.3e9,disk_total:200e9,network_rx:0,network_tx:0,uptime_seconds:uptimeValue,load:'0.48 0.32 0.28',nginx_active:true,sampled_at:stamp,counts:{sites:0,running_sites:0,pending_jobs:0,attention_jobs:0}},
 '/sites':[], '/sites/traffic':{days:[],sites:[],partial:false,updated_at:stamp},'/certificates':[], '/jobs':[], '/audit':[],
 '/notifications':{notifications:[],unread:3},'/runtimes':{installed:[],catalog:[],retired:[]},'/software':{catalog:[],status:[]},
 '/app-registry':{catalog:{schema_version:1,generated_at:stamp,repository:'local-visual-fixture',apps:[]},status:[],source:{source:'constructed',stale:false}},
 '/databases':{databases:[],servers:[],backups:[],actual:{servers:[]}},'/databases/metrics':{metrics:[]},'/databases/connections':{connections:[]},'/databases/connections/history':{samples:[]},'/databases/backup-jobs':[], '/databases/accounts':[], '/databases/imports':[], '/redis/instances':{instances:[]},
};
const reply=(value:unknown,status=200)=>new Response(JSON.stringify(value),{status,headers:{'Content-Type':'application/json'}});
window.fetch=async(input,init)=>{
 const url=new URL(typeof input==='string'?input:input instanceof URL?input.href:input.url,location.href);
 if(!url.pathname.includes('/api/'))return nativeFetch(input,init);
 const path=url.pathname.slice(url.pathname.indexOf('/api/')+4),method=init?.method||'GET';calls.push({path,method});
 const isInstance=path==='/databases/instances',match=/^\/databases\/instances\/([a-f0-9]{32})\/databases$/.exec(path);
 if(method==='POST'&&(isInstance||match)){
  const body=JSON.parse(String(init?.body)),key=new Headers(init?.headers).get('Idempotency-Key'),kind=isInstance?'instance':'database';saved.posts.push({path,key,body});
  const original=saved.jobs.find((j:any)=>j.request_key===key);if(original){update();return reply({job_id:original.id},202)}
  const number=saved.jobs.length+1,id=number.toString(16).padStart(32,'0'),target=match?.[1]||('f'+number.toString(16).padStart(31,'0'));
  const job={id,target_id:target,site_id:'',site_name:body.name,kind:isInstance?'create_instance':'create_database',state:'queued',steps:[],error:'',payload:'{}',created_at:stamp,updated_at:stamp,request_key:key};saved.jobs.push(job);
  if(isInstance)saved.servers.push({id:target,...body,status:'creating',created_at:stamp});else saved.databases.push({id:'e'+number.toString(16).padStart(31,'0'),server_id:target,name:body.name,username:'constructed_user',status:'creating',revision:0,created_at:stamp});
  update();if(!saved.lost[kind]){saved.lost[kind]=true;update();throw new TypeError('构造：创建登记后回复断开')}
  return reply({job_id:job.id},202);
 }
 if(method==='GET'&&path==='/databases')return reply({servers:[...baseServers,...saved.servers],databases:saved.databases,backups:[],actual:{servers:baseServers.map(s=>({...s,service_state:'active',authenticated:true,version:s.release_id.replace('mysql-',''),socket:'/run/constructed-'+s.id+'/mysql.sock',data_dir:'/srv/constructed/'+s.id,system_user:'constructed'}))}});
 if(method==='GET'&&path==='/runtimes')return reply({installed:['8.0.46','8.4.11'].map(version=>({id:'mysql-'+version,family:'mysql',version,status:'installed'})),catalog:[],retired:[]});
 if(method==='GET'&&(path==='/jobs'||path.startsWith('/jobs/'))){if(progressFail&&saved.jobs.length)return reply({error:'构造：仅任务进度读取失败'},503);return reply(path==='/jobs'?saved.jobs:saved.jobs.find((j:any)=>path==='/jobs/'+j.id))}
 if(method==='GET'&&path in values)return reply(values[path]);
 if(method==='POST'&&path==='/session/activity')return reply({ok:true});
 return reply({error:'构造框架拒绝未知请求 '+method+' '+path},405);
};
createApp(App).use(ElementPlus,{locale:zhCn}).mount('#app');
const qa=document.createElement('section');qa.setAttribute('aria-label','M720构造故障控制');qa.style.cssText='margin:20px;padding:12px;overflow-wrap:anywhere';qa.textContent='仅真实App和构造API，未连接实际账户、Core、Root或MySQL。';
const controls:[string,()=>void][]=[['清空本用例构造记录',()=>{storageFail=false;sessionStorage.removeItem(qaKey);sessionStorage.removeItem(requestKey);location.reload()}],['模拟记录写入失败',()=>{storageFail=true;update()}],['恢复记录写入',()=>{storageFail=false;update()}],['模拟任务进度读取失败',()=>{progressFail=true;update()}],['恢复任务进度读取',()=>{progressFail=false;update()}],['放入损坏的原记录',()=>{storageFail=false;sessionStorage.setItem(requestKey,'{bad');location.reload()}]];
for(const [label,action] of controls){const b=document.createElement('button');b.textContent=label;b.onclick=action;qa.append(b)}
const out=document.createElement('pre');out.dataset.qaSummary='';out.style.cssText='white-space:pre-wrap;max-width:100%';qa.append(out);document.body.append(qa);update();
