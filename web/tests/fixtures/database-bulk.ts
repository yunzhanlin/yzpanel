import {createApp,h,ref} from "vue";
import ElementPlus from "element-plus";
import zhCn from "element-plus/es/locale/lang/zh-cn";
import "element-plus/dist/index.css";
import "element-plus/theme-chalk/dark/css-vars.css";
import "../../src/style.css";
import DatabaseManager from "../../src/DatabaseManager.vue";

const mode=new URL(location.href).searchParams.get('case')||'partial';
if(!['partial','hold','quota'].includes(mode))throw new Error('Unknown local test case');
const variant=new URL(location.href).searchParams.get('variant')||'';
if(!['','mobile'].includes(variant))throw new Error('Unknown local test variant');
const username=`component_m690_${mode}${variant?'_'+variant:''}`,serverKey=`m690-fixture-server-${mode}${variant?'_'+variant:''}`;
const csrf=ref('fixture-only'),viewed=ref(''),quota=ref(mode==='quota'),release=ref<(()=>void)>();
type RecordState={jobs:Record<string,{id:string;database_id:string}>,calls:{target:string;key:string}[],dropDone:boolean,releaseDone:boolean};
const state=ref<RecordState>(JSON.parse(sessionStorage.getItem(serverKey)||'{"jobs":{},"calls":[],"dropDone":false,"releaseDone":false}'));
const nativeSet=Storage.prototype.setItem;
Storage.prototype.setItem=function(k:string,v:string){if(quota.value && k===`panel::mysql-backup-batch:v1:${username}`)throw new DOMException('构造标签页存储已满','QuotaExceededError');return nativeSet.call(this,k,v);};
function save(){nativeSet.call(sessionStorage,serverKey,JSON.stringify(state.value));}
const stamp=new Date().toISOString(),server={id:'a'.repeat(32),name:'参考 MySQL',release_id:'mysql-8.4.11',port:13306,status:'running',created_at:stamp};
const rows=['website_db','blog_db','shop_db'].map((name,i)=>({id:String(i+1).repeat(32),server_id:server.id,name,username:`app_${name}`,status:'ready',revision:1,created_at:stamp}));
if(variant==='mobile')rows.push({id:'4'.repeat(32),server_id:server.id,name:'pending_'+'x'.repeat(24),username:'app_pending',status:'creating',revision:1,created_at:stamp},{id:'5'.repeat(32),server_id:server.id,name:'trashed_db',username:'app_trashed',status:'quarantined',revision:1,created_at:stamp});
async function api<T>(path:string,method='GET',body?:unknown,key?:string):Promise<T>{
 if(method==='GET'){
  if(path==='/me')return {username} as T;
  if(path==='/databases')return {servers:[server],databases:rows,backups:[],actual:{servers:[{id:server.id,service_state:'active',release_id:server.release_id,port:server.port,authenticated:true,version:'8.4.11',socket:'/run/private-fixture/mysql.sock',data_dir:'/private-fixture',system_user:'fixture'}]}} as T;
  if(path==='/databases/metrics')return {metrics:rows.map((r,i)=>({server_id:server.id,name:r.name,bytes:[256e6,128e6,512e6][i]??0,charset:'utf8mb4'}))} as T;
  if(path==='/databases/connections')return {connections:[{server_id:server.id,clients:12}]} as T;
  if(path==='/databases/connections/history')return {samples:[]} as T;
  if(path==='/databases/backup-jobs')return Object.values(state.value.jobs).map(j=>({id:j.id,kind:'backup_database',state:'queued',database_name:rows.find(r=>r.id===j.database_id)?.name,created_at:stamp,updated_at:stamp})) as T;
  if(path==='/redis/instances')return {instances:variant==='mobile'?[{id:'b'.repeat(32),name:'session_cache',status:'running',clients:1,used_memory:1024,created_at:stamp,logical_dbs:[{index:0,keys:2}]}]:[]} as T;
  if(path==='/databases/accounts' || path==='/databases/imports')return [] as T;
 }
 const target=rows.find(r=>path===`/databases/items/${r.id}/backup`);
 if(method==='POST' && target){
  if(!key)throw new Error('构造接收端要求原请求编号');
  state.value.calls.push({target:target.id,key});
  let j=state.value.jobs[key];if(j && j.database_id!==target.id)throw new Error('原请求编号用于其他库');
  if(!j){j={id:(Object.keys(state.value.jobs).length+100).toString(16).padStart(32,'0'),database_id:target.id};state.value.jobs[key]=j;}
  save();
  if(mode==='hold' && !state.value.releaseDone)await new Promise<void>(resolve=>{release.value=()=>{state.value.releaseDone=true;save();release.value=undefined;resolve();};});
  if(mode==='partial' && target.id===rows[1]!.id && !state.value.dropDone){state.value.dropDone=true;save();throw new TypeError('构造第二个库已登记但回复丢失');}
  return {job_id:j.id} as T;
 }
 throw new Error(`构造接收端拒绝 ${method} ${path} ${body===undefined?'':'(body omitted)'}`);
}
createApp({setup:()=>()=>h('main',{style:'padding:16px;max-width:1468px;margin:auto;min-width:0'},[
 h('section',{class:'page-heading plain-heading'},[h('div',[h('h1','数据库管理'),h('p','本地构造批量备份登记，不连接真实面板或 MySQL。')])]),
 h(DatabaseManager,{csrf:csrf.value,api,installed:[{id:'mysql-8.4.11',family:'mysql',version:'8.4.11',status:'installed'}],onJob:async(id:string)=>{viewed.value=id;},openRedis:()=>{throw new Error('构造场景不操作 Redis');}}),
 h('aside',{'aria-label':'批量备份构造控制',style:'margin-top:16px;padding:12px;border:1px solid #ccd5df;overflow-wrap:anywhere'},[
  h('p','这是内存/标签页接收端，只证明实际组件行为，不是实际 SQL 备份、Root 或自然计划证明。'),
  h('button',{onClick:()=>release.value?.(),disabled:!release.value,style:'position:fixed;bottom:12px;right:12px;z-index:5000'},'释放原备份回复'),
  h('button',{onClick:()=>{csrf.value+='-changed';},style:'position:fixed;bottom:12px;left:12px;z-index:5000'},'切换构造会话'),
  h('button',{onClick:()=>{quota.value=false;}},'解除构造存储失败'),
  h('button',{onClick:()=>document.documentElement.classList.toggle('dark')},'切换深色'),
  h('output',{'aria-label':'构造登记请求数'},String(state.value.calls.length)),
  h('output',{'aria-label':'构造唯一任务数'},String(Object.keys(state.value.jobs).length)),
  h('output',{'aria-label':'查看的原任务'},viewed.value),
  h('pre',{'aria-label':'原请求与目标记录',style:'white-space:pre-wrap'},JSON.stringify(state.value,null,2)),
 ])
])}).use(ElementPlus,{locale:zhCn}).mount('#app');
