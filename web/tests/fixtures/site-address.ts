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
const calls:{method:string;path:string}[]=[];
const values:Record<string,unknown>={
 '/bootstrap':{initialized:true},'/me':{username:'admin',csrf:'local-reference-only',role:'admin',menu_ids:[...menuPermissionIDs]},
 '/overview':{hostname:'reference-fixture',os:'Debian GNU/Linux 12',arch:'amd64',cpu_cores:4,cpu_percent:12,memory_percent:36,memory_used:5.8e9,memory_total:16e9,disk_percent:28,disk_used:56.3e9,disk_total:200e9,network_rx:0,network_tx:0,uptime_seconds:uptimeValue,load:'0.48 0.32 0.28',nginx_active:true,sampled_at:stamp,counts:{sites:0,running_sites:0,pending_jobs:0,attention_jobs:0}},
 '/sites':[], '/sites/traffic':{days:[],sites:[],partial:false,updated_at:stamp},'/certificates':[], '/jobs':[], '/audit':[],
 '/notifications':{notifications:[],unread:3},'/runtimes':{installed:[],catalog:[],retired:[]},'/software':{catalog:[],status:[]},
 '/app-registry':{catalog:{schema_version:1,generated_at:stamp,repository:'local-visual-fixture',apps:[]},status:[],source:{source:'constructed',stale:false}},
 '/databases':{databases:[],servers:[],backups:[],actual:{servers:[]}},'/databases/metrics':{metrics:[]},'/databases/connections':{connections:[]},'/databases/connections/history':{samples:[]},'/databases/backup-jobs':[], '/databases/accounts':[], '/databases/imports':[], '/redis/instances':{instances:[]},
};
// All website/public/TLS data below is constructed; no network visits.
const certificate='e'.repeat(32);
const addressRows=[
 {id:'a'.repeat(32),name:'仅服务器本机',domain:'private.example.test',public:false,tls:true},
 {id:'b'.repeat(32),name:'配置的HTTP入口',domain:'public.example.test',public:true,tls:false},
 {id:'c'.repeat(32),name:'配置的HTTPS入口',domain:'secure.example.test',public:true,tls:true},
 {id:'d'.repeat(32),name:'本地域名测试',domain:'local-case.localhost',public:true,tls:false},
].map(v=>({id:v.id,name:v.name,domain:v.domain,slug:v.domain.split('.')[0],status:'running',runtime:{state:'running',detail:'构造：服务进程存在，不代表外部访问已核对',checked_at:stamp},created_at:stamp,runtime_instance_id:'static',php_version_id:'',settings_revision:1,settings:{public_ingress:v.public,domains:[],document_root:'',index_files:['index.php','index.html'],mode:'files',rewrite:'none',rules:[],proxy_url:'',redirect_url:'',redirect_code:302,preserve_uri:false,web_server:'nginx',...(v.tls?{tls:{certificate_id:certificate,redirect:false}}:{})}}));
values['/sites']=addressRows;
for(const site of addressRows)values['/sites/'+site.id+'/settings']=site;
values['/certificates']=[{id:certificate,name:'本地构造证书',domains:['private.example.test','secure.example.test'],not_after:'2027-01-01T00:00:00Z',status:'valid',trusted:false}];
window.fetch=async(input,init)=>{
 const url=new URL(typeof input==='string'?input:input instanceof URL?input.href:input.url,location.href);
 if(!url.pathname.includes('/api/'))return nativeFetch(input,init);
 const path=url.pathname.slice(url.pathname.indexOf('/api/')+4),method=init?.method||'GET';calls.push({path,method});
 if(method==='GET'&&path in values)return new Response(JSON.stringify(values[path]),{headers:{'Content-Type':'application/json'}});
 if(method==='POST'&&path==='/session/activity')return new Response('{"ok":true}',{headers:{'Content-Type':'application/json'}});
 return new Response(JSON.stringify({error:'构造框架拒绝未知请求 '+method+' '+path}),{status:405,headers:{'Content-Type':'application/json'}});
};
createApp(App).use(ElementPlus,{locale:zhCn}).mount('#app');
const control=document.createElement('aside');control.setAttribute('aria-label','参考框架构造说明');control.style.cssText='position:relative;margin:24px 16px;padding:12px;overflow-wrap:anywhere';control.textContent='仅本地构造数据与真实App，用于网站访问地址核对，不是安装版或真实服务。';
const palette=document.createElement('div');palette.style.cssText='display:flex;gap:8px;flex-wrap:wrap;margin-top:12px';
for(const color of ['#ff0000','#00ff00','#0000ff','#08ad5b','#172833','#f2f5f8','#ffffff','#000000']){const swatch=document.createElement('div');swatch.dataset.calibration=color;swatch.style.cssText=`width:80px;height:40px;background:${color}`;palette.append(swatch);}control.append(palette);document.body.append(control);
Object.defineProperty(window,'panelReferenceCalls',{get:()=>structuredClone(calls)});
