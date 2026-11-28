import {createApp,h,ref} from "vue";
import ElementPlus from "element-plus";
import zhCn from "element-plus/es/locale/lang/zh-cn";
import "element-plus/dist/index.css";
import "element-plus/theme-chalk/dark/css-vars.css";
import "../../src/style.css";
import DatabaseManager from "../../src/DatabaseManager.vue";

// A local component receiver only: no network, MySQL, worker or systemd.
const actor='component_m700_instances',store='m700-construction-receiver';
type State={calls:{target:string;key:string}[];jobs:Record<string,{id:string;target:string}>;dropped:boolean};
const state=ref<State>(JSON.parse(sessionStorage.getItem(store)||'{"calls":[],"jobs":{},"dropped":false}'));
const variant=ref('normal'),release=ref<()=>void>(),viewed=ref('');
const save=()=>sessionStorage.setItem(store,JSON.stringify(state.value));
const stamp=new Date().toISOString();
const servers=[{id:'a'.repeat(32),name:'应用数据库',release_id:'mysql-8.0.46',port:13306,status:'running',created_at:stamp},{id:'b'.repeat(32),name:'报表数据库',release_id:'mysql-8.4.11',port:13307,status:'running',created_at:stamp}];
const rows=servers.map((server,i)=>({id:String(i+1).repeat(32),server_id:server.id,name:'same_name',username:'app_'+i,status:'ready',revision:i+7,created_at:stamp}));
function inventory(){
 const list=servers.map(server=>({...server}));
 if(variant.value==='renamed')list[0]!.name='<img src=x onerror="alert(1)"> 重命名实例';
 if(variant.value==='collision')for(const server of list){server.name='同名实例';server.release_id='mysql-8.4.11';}
 if(variant.value==='long')for(const server of list)server.name='很长的实例名称'.repeat(24);
 if(variant.value==='missing')list.splice(0,1);
 return list.reverse(); // Lookup must follow immutable server_id, not position.
}
async function api<T>(path:string,method='GET',body?:unknown,key?:string):Promise<T>{
 if(method==='GET'){
  if(path==='/me')return {username:actor} as T;
  if(path==='/databases')return {servers:inventory(),databases:rows,backups:[],actual:{servers:servers.map(s=>({id:s.id,service_state:'active',release_id:s.release_id,port:s.port,authenticated:true,version:s.release_id.slice(6),socket:'/run/fixture.sock',data_dir:'/fixture',system_user:'fixture'}))}} as T;
  if(path==='/databases/metrics')return {metrics:rows.map(r=>({server_id:r.server_id,name:r.name,bytes:1024,charset:'utf8mb4'}))} as T;
  if(path==='/databases/connections')return {connections:servers.map(s=>({server_id:s.id,clients:2}))} as T;
  if(path==='/databases/connections/history')return {samples:[]} as T;
  if(path==='/databases/backup-jobs')return Object.values(state.value.jobs).map(j=>({id:j.id,kind:'backup_database',state:'queued',database_name:'same_name',created_at:stamp,updated_at:stamp})) as T;
  if(path==='/redis/instances')return {instances:[]} as T;
  if(path==='/databases/accounts' || path==='/databases/imports')return [] as T;
 }
 const target=rows.find(r=>path===`/databases/items/${r.id}/backup`);
 if(method==='POST' && target){
  if(!key)throw new Error('Missing original key');
  state.value.calls.push({target:target.id,key});let job=state.value.jobs[key];
  if(job && job.target!==target.id)throw new Error('Original key changed database');
  if(!job){job={id:(Object.keys(state.value.jobs).length+700).toString(16).padStart(32,'0'),target:target.id};state.value.jobs[key]=job;}
  save();
  if(!state.value.dropped){await new Promise<void>(resolve=>{release.value=resolve;});release.value=undefined;state.value.dropped=true;save();throw new Error('构造原接收端已登记但回复丢失');}
  return {job_id:job.id} as T;
 }
 throw new Error(`Constructed receiver rejects ${method} ${path}; body present=${body!==undefined}`);
}
createApp({setup:()=>()=>h('main',{style:'padding:16px;max-width:1468px;margin:auto;min-width:0'},[
 h('h1','批量备份实例身份：本地构造接收端'),
 h(DatabaseManager,{api,csrf:'fixture-only',installed:servers.map(s=>({id:s.release_id,family:'mysql',version:s.release_id.slice(6),status:'installed'})),onJob:async(id:string)=>{viewed.value=id;},openRedis:()=>{throw new Error('No Redis in this fixture');}}),
 h('aside',{'aria-label':'M700构造控制',style:'padding:12px;overflow-wrap:anywhere'},[
  h('p','不是安装版或真实SQL备份；本地构造接收器只验证组件与原请求显示。'),
  h('button',{onClick:()=>release.value?.(),disabled:!release.value},'释放并丢失原回复'),
  ...['normal','renamed','collision','long','missing'].map(v=>h('button',{onClick:()=>{variant.value=v;}},'构造实例-'+v)),
  h('button',{onClick:()=>document.documentElement.classList.toggle('dark')},'切换构造深色'),
  h('output',{'aria-label':'构造请求数'},String(state.value.calls.length)),
  h('output',{'aria-label':'构造唯一任务数'},String(Object.keys(state.value.jobs).length)),
  h('output',{'aria-label':'打开的原任务'},viewed.value),
  h('pre',{'aria-label':'构造请求原件',style:'white-space:pre-wrap;overflow-wrap:anywhere'},JSON.stringify(state.value,null,2))
 ])
])}).use(ElementPlus,{locale:zhCn}).mount('#app');
