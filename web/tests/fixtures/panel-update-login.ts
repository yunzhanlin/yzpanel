import {createApp} from 'vue';
import ElementPlus from 'element-plus';
import zhCn from 'element-plus/es/locale/lang/zh-cn';
import 'element-plus/dist/index.css';
import 'element-plus/theme-chalk/dark/css-vars.css';
import '../../src/style.css';
import App from '../../src/App.vue';
import {menuPermissionIDs} from '../../src/menuPermissions';
// Private constructed responses only; no external Core or credentials.
const stamp='2026-11-28T10:00:00Z',uptimeValue=86400;const nativeFetch=window.fetch.bind(window);
const query=new URLSearchParams(location.search),role=query.get('role')||'admin';let loggedIn=sessionStorage.getItem('reminder-app-login')==='1';
const calls:{method:string;path:string}[]=[];let checks=0,posts=0;
const values:Record<string,unknown>={
 '/bootstrap':{initialized:true},'/me':{username:'admin',csrf:'local-reference-only',role:'admin',menu_ids:[...menuPermissionIDs]},
 '/overview':{hostname:'reference-fixture',os:'Debian GNU/Linux 12',arch:'amd64',cpu_cores:4,cpu_percent:12,memory_percent:36,memory_used:5.8e9,memory_total:16e9,disk_percent:28,disk_used:56.3e9,disk_total:200e9,network_rx:0,network_tx:0,uptime_seconds:uptimeValue,load:'0.48 0.32 0.28',nginx_active:true,sampled_at:stamp,counts:{sites:0,running_sites:0,pending_jobs:0,attention_jobs:0}},
 '/sites':[], '/sites/traffic':{days:[],sites:[],partial:false,updated_at:stamp},'/certificates':[], '/jobs':[], '/audit':[],
 '/notifications':{notifications:[],unread:3},'/runtimes':{installed:[],catalog:[],retired:[]},'/software':{catalog:[],status:[]},
 '/app-registry':{catalog:{schema_version:1,generated_at:stamp,repository:'local-visual-fixture',apps:[]},status:[],source:{source:'constructed',stale:false}},
 '/databases':{databases:[],servers:[],backups:[],actual:{servers:[]}},'/databases/metrics':{metrics:[]},'/databases/connections':{connections:[]},'/databases/connections/history':{samples:[]},'/databases/backup-jobs':[], '/databases/accounts':[], '/databases/imports':[], '/redis/instances':{instances:[]},
};

const out=document.createElement('output');out.setAttribute('aria-label','自动提醒请求记录');document.body.append(out);
const show=()=>{out.textContent=JSON.stringify({checks,posts,calls})};show();
const reply=(value:unknown,status=200)=>new Response(JSON.stringify(value),{status,headers:{'Content-Type':'application/json'}});
window.fetch=async(input,init)=>{
 const url=new URL(typeof input==='string'?input:input instanceof URL?input.href:input.url,location.href);
 if(!url.pathname.includes('/api/'))return nativeFetch(input,init);
 const path=url.pathname.slice(url.pathname.indexOf('/api/')+4),method=init?.method||'GET';calls.push({path,method});show();
 const me={username:'admin',csrf:'constructed-session-only',role:role==='viewer'?'viewer':'admin',menu_ids:role==='admin'?[...menuPermissionIDs]:['overview']};
 if(path==='/bootstrap')return reply({initialized:true});
 if(path==='/login'&&method==='POST'){loggedIn=true;sessionStorage.setItem('reminder-app-login','1');return reply(me)}
 if(!loggedIn)return reply({error:'请先登录'},401);
 if(path==='/me')return reply(me);
 if(path==='/logout'){loggedIn=false;sessionStorage.removeItem('reminder-app-login');return reply({ok:true})}
 if(path==='/panel-update/status')return reply({current:'0.1.0-dev.722-m752',job:null});
 if(path==='/panel-update/check'){checks++;show();return reply({current:'0.1.0-dev.722-m752',version:'0.1.0-dev.723-m753',repository:'yunzhanlin/yzpanel',preview:true,update_available:true})}
 if(path==='/panel-update'&&method==='POST'){posts++;show();return reply({error:'构造登录测试不允许升级'},409)}
 if(path in values)return reply(values[path]);
 if(method==='POST'&&path==='/session/activity')return reply({ok:true});
 return reply({error:'constructed endpoint unavailable'},405);
};
createApp(App).use(ElementPlus,{locale:zhCn}).mount('#app');
