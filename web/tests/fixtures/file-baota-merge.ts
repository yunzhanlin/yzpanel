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
// Comparable density only: all rows and API replies are constructed, not
// actual panel data. Dates follow this fixture's current clock without changing it.
const sampleNames=['www','blog','api','shop','test','demo','m','static','portal','docs','help','media','cdn','office','wiki','status','dev','legacy'];
const notes=['企业官网','博客','API 接口','电商网站','测试环境','演示站点','移动端','静态资源'];
const versions=['8.2','7.4','8.1','8.2','7.4','8.1','8.0','7.4'];
const sampleSites=sampleNames.map((name,i)=>({id:(i+1).toString(16).padStart(32,'0'),name:notes[i]||name,domain:name+'.example.com',slug:name,status:i===4||i===17?'stopped':'running',runtime:{state:i===4||i===17?'paused':'running',detail:'明确构造状态'},created_at:stamp,runtime_instance_id:'',php_version_id:'php-'+(versions[i%versions.length]),settings_revision:1,settings:{domains:[name+'.example.com'],public_ingress:false,tls:{certificate_id:i===3||i===6?'':(i+100).toString(16).padStart(32,'0')}}}));
const certificates=sampleSites.filter(x=>x.settings.tls.certificate_id).map((site,i)=>({id:site.settings.tls.certificate_id,not_after:new Date(Date.now()+([2,4,17].includes(sampleSites.indexOf(site))?([2,4,17].indexOf(sampleSites.indexOf(site))+1)*7:180+i)*86400000).toISOString(),status:[2,4,17].includes(sampleSites.indexOf(site))?'expiring':'valid'}));
values['/sites']=sampleSites;values['/certificates']=certificates;
values['/sites/traffic']={days:[700,600,890,862.5,810,910,700].map((mb,i)=>({date:'2024-06-'+String(i+4).padStart(2,'0'),bytes:Math.round(mb*1048576),requests:[300000,250000,450000,482000,460000,470000,420000][i]})),sites:sampleSites.map((site,i)=>({id:site.id,today_bytes:Math.round(([56.2,12.8,28.5,8.1,1.2,32.6,5.3,18.9][i%8])*1048576)})),partial:false,updated_at:stamp};
(values['/overview'] as {counts:unknown}).counts={sites:18,running_sites:16,pending_jobs:0,attention_jobs:0};
const trafficMode=new URL(location.href).searchParams.get('traffic')||'normal';
const trafficValue=values['/sites/traffic'] as {days:{date:string;bytes:number;requests:number}[]};
if(trafficMode==='zero')trafficValue.days.forEach(day=>{day.bytes=0;day.requests=0;});
if(trafficMode==='small')trafficValue.days.forEach((day,i)=>{day.bytes=[0,1,2,3,2,1,0][i];day.requests=[0,1,1,2,1,1,0][i];});
if(trafficMode==='large')trafficValue.days.forEach((day,i)=>{day.bytes=(i+1)*1099511627776;day.requests=(i+1)*100000000;});
if(trafficMode==='one')trafficValue.days=trafficValue.days.slice(0,1);
if(trafficMode==='malformed')(trafficValue.days[2] as unknown as {requests:null}).requests=null;

const accountMode=new URL(location.href).searchParams.get('account');
if(accountMode==='long')(values['/me'] as {username:string}).username='maintainer_'+('team'.repeat(5));
const fileEntries=[{name:'assets',path:'assets',kind:'directory',size:0,mode:'0755',owner:'www-data',modified_at:stamp},{name:'images',path:'images',kind:'directory',size:0,mode:'0755',owner:'www-data',modified_at:stamp},...['index.php','notes.txt','archive.zip'].map((name,i)=>({name,path:name,kind:'file',size:1024*(i+1),mode:'0644',owner:'root',modified_at:stamp}))];
const callsOutput=document.createElement('output');callsOutput.id='visual-constructed-requests';callsOutput.setAttribute('aria-label','构造请求记录');callsOutput.style.cssText='display:block;max-height:40px;overflow:auto';
function publishCalls(){callsOutput.textContent=JSON.stringify(calls);}
let trafficReadCount=0;
window.fetch=async(input,init)=>{
 const url=new URL(typeof input==='string'?input:input instanceof URL?input.href:input.url,location.href);
 if(!url.pathname.includes('/api/'))return nativeFetch(input,init);
 const path=url.pathname.slice(url.pathname.indexOf('/api/')+4),method=init?.method||'GET';calls.push({path,method});publishCalls();
 if(method==='GET'&&path==='/sites/traffic'&&trafficMode==='stale'&&++trafficReadCount===2){
  const invalid=structuredClone(values[path]) as {days:{requests:unknown}[]};invalid.days[2].requests=null;
  return new Response(JSON.stringify(invalid),{headers:{'Content-Type':'application/json'}});
 }
 if(method==='GET'&&/^\/sites\/[a-f0-9]{32}\/files$/.test(path))return new Response(JSON.stringify({entries:fileEntries,directory:{name:'public',path:'.',kind:'directory',mode:'0755',modified_at:stamp},total:fileEntries.length,page:1,truncated:false}),{headers:{'Content-Type':'application/json'}});
 if(method==='GET'&&path==='/filesystem')return new Response(JSON.stringify({entries:[],total:0,page:1,truncated:false}),{headers:{'Content-Type':'application/json'}});
 if(method==='GET'&&path in values)return new Response(JSON.stringify(values[path]),{headers:{'Content-Type':'application/json'}});
 if(method==='POST'&&path==='/session/activity')return new Response('{"ok":true}',{headers:{'Content-Type':'application/json'}});
 return new Response(JSON.stringify({error:'构造框架拒绝未知请求 '+method+' '+path}),{status:405,headers:{'Content-Type':'application/json'}});
};
createApp(App).use(ElementPlus,{locale:zhCn}).mount('#app');
const control=document.createElement('aside');control.setAttribute('aria-label','参考框架构造说明');control.style.cssText='position:relative;margin:24px 16px;padding:12px;overflow-wrap:anywhere';control.textContent='仅本地构造数据与真实App，用于框架排版，不是安装版或真实服务。';
const palette=document.createElement('div');palette.style.cssText='display:flex;gap:8px;flex-wrap:wrap;margin-top:12px';
for(const color of ['#ff0000','#00ff00','#0000ff','#08ad5b','#172833','#f2f5f8','#ffffff','#000000']){const swatch=document.createElement('div');swatch.dataset.calibration=color;swatch.style.cssText=`width:80px;height:40px;background:${color}`;palette.append(swatch);}control.append(palette,callsOutput);document.body.append(control);
Object.defineProperty(window,'panelReferenceCalls',{get:()=>structuredClone(calls)});
