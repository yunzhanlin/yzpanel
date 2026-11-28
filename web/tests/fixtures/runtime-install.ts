import {createApp,h,ref} from 'vue';
import ElementPlus,{ElMessage,ElMessageBox} from 'element-plus';
import zhCn from 'element-plus/es/locale/lang/zh-cn';
import 'element-plus/dist/index.css';
import 'element-plus/theme-chalk/dark/css-vars.css';
import '../../src/style.css';
import RuntimeInstallRequests from '../../src/RuntimeInstallRequests.vue';
const mode=new URL(location.href).searchParams.get('case')||'single';
if(!['single','bundle','legacy','quota','hold','epochs','close'].includes(mode))throw Error('Unknown fixture');
const actor=ref('qa_m692_'+mode),csrf=ref('fixture-only'),selected=ref('nginx-1.31.8'),manager=ref<InstanceType<typeof RuntimeInstallRequests>>(),shown=ref<string[]>([]),viewJobs=ref(false),quota=ref(mode==='quota'),release=ref<()=>void>();
type ServerState={calls:{path:string;body:unknown;key:string}[];receipts:Record<string,{job_ids:string[];installed:string[]}>;dropDone:boolean;releaseDone:boolean;legacySeeded:boolean};
const serverKey='m692-runtime-receiver-'+mode;
const state=ref<ServerState>(JSON.parse(sessionStorage.getItem(serverKey)||'{"calls":[],"receipts":{},"dropDone":false,"releaseDone":false,"legacySeeded":false}'));
const nativeSet=Storage.prototype.setItem;
Storage.prototype.setItem=function(k:string,v:string){if(quota.value&&k===`panel::runtime-install:v1:${actor.value}`)throw new DOMException('构造存储已满','QuotaExceededError');return nativeSet.call(this,k,v);};
const save=()=>nativeSet.call(sessionStorage,serverKey,JSON.stringify(state.value));
if(mode==='legacy'&&!state.value.legacySeeded){nativeSet.call(sessionStorage,'panel-pending-bundle',JSON.stringify({signature:'nginx-1.31.8|php-8.5.0',key:'12345678-1234-4234-8234-123456789abc'}));state.value.legacySeeded=true;save();}
const heldReplies:(()=>void)[]=[];
function refreshRelease(){release.value=heldReplies.length?()=>{state.value.releaseDone=true;save();heldReplies.shift()!();refreshRelease();}:undefined;}
async function api<T>(path:string,method='GET',body?:unknown,key?:string):Promise<T>{
 if(method!=='POST'||!['/runtimes/install','/runtimes/install-bundle'].includes(path)||!key)throw Error('Unexpected fixture request');
 state.value.calls.push({path,body:JSON.parse(JSON.stringify(body)),key});let receipt=state.value.receipts[key];
 if(!receipt){const b=body as {release_id?:string;release_ids?:string[]};const ids=b.release_ids||[b.release_id!];receipt={job_ids:ids.map((_,i)=>(100+Object.keys(state.value.receipts).length*5+i).toString(16).padStart(32,'0')),installed:[]};state.value.receipts[key]=receipt;}save();
 if(['hold','epochs'].includes(mode)&&!state.value.releaseDone)await new Promise<void>(resolve=>{heldReplies.push(resolve);refreshRelease();});
 if(['single','bundle','legacy','close'].includes(mode)&&!state.value.dropDone){state.value.dropDone=true;save();throw new TypeError('构造接收已登记但回复丢失');}
 return (path==='/runtimes/install'?{job_id:receipt.job_ids[0]}:receipt) as T;
}
async function submit(kind:'single'|'bundle'){
 const ids=kind==='single'?[selected.value]:[selected.value,'php-8.5.0'];
 try{await ElMessageBox.confirm('仅登记构造接收端任务，不安装软件。','构造安装确认',{confirmButtonText:'确认构造登记',cancelButtonText:'取消'});await manager.value?.submit(kind==='single'?'Nginx 构造版本':'LNMP 构造组合',kind,ids);}catch(e){if(e instanceof Error)ElMessage.error(e.message);}
}
createApp({setup:()=>()=>h('main',{style:'padding:20px;max-width:1000px;margin:auto;min-width:0'},[
 h('h1','软件商店安装请求'),h('p','实际组件 / 构造接收端，不安装运行环境或连接真实面板。'),
 h('section',{style:'display:flex;flex-wrap:wrap;gap:8px;margin:16px 0'},[
  h('button',{disabled:!manager.value?.canBegin,onClick:()=>submit('single')},'安装所选版本'),
  h('button',{disabled:!manager.value?.canBegin,onClick:()=>submit('bundle')},'安装当前组合'),
  h('button',{onClick:()=>{selected.value=selected.value==='nginx-1.31.8'?'nginx-1.30.8':'nginx-1.31.8';}},'改变当前选择'),
  h('output',{'aria-label':'当前构造选择'},selected.value),
 ]),
 h(RuntimeInstallRequests,{ref:manager,actor:actor.value,csrf:csrf.value,api,onRegistered:(ids:string[])=>{shown.value=ids;},onShowjobs:()=>{viewJobs.value=true;}}),
 h('section',{'aria-label':'运行环境构造控制',style:'overflow-wrap:anywhere'},[
  h('button',{onClick:()=>{actor.value=actor.value.endsWith('_other')?'qa_m692_'+mode:'qa_m692_'+mode+'_other';csrf.value+='x';}},'切换构造账号'),
  h('button',{onClick:()=>release.value?.(),disabled:!release.value},'释放原回复'),
  h('button',{onClick:()=>{quota.value=false;}},'解除构造存储失败'),
  h('button',{onClick:()=>document.documentElement.classList.toggle('dark')},'切换深色'),
  h('output',{'aria-label':'构造POST次数'},String(state.value.calls.length)),
  h('output',{'aria-label':'构造原请求数量'},String(Object.keys(state.value.receipts).length)),
  h('output',{'aria-label':'已展示原任务'},shown.value.join(',')),
  h('output',{'aria-label':'已打开任务中心'},String(viewJobs.value)),
  h('pre',{'aria-label':'原安装请求接收记录',style:'white-space:pre-wrap'},JSON.stringify(state.value,null,2)),
 ])
])}).use(ElementPlus,{locale:zhCn}).mount('#app');
