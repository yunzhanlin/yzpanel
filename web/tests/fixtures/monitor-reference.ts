import {createApp,h,ref} from "vue";
import ElementPlus from "element-plus";
import zhCn from "element-plus/es/locale/lang/zh-cn";
import "element-plus/dist/index.css";
import "element-plus/theme-chalk/dark/css-vars.css";
import "../../src/style.css";
import MonitoringManager from "../../src/MonitoringManager.vue";

// Reference-layout data only. No real host, sampling, SQL or service is used.
const calls=ref<string[]>([]),broken=ref(false);
const manager=ref<InstanceType<typeof MonitoringManager>>();
const names=['nginx','mysqld','php-fpm','redis-server','sshd'];
const rows=names.map((name,i)=>({pid:[1234,5678,9012,3456,7890][i]!,name,cpu_percent:[6.8,4.2,3.1,1.8,.6][i]!,memory:Math.round([256,1228.8,512,128,42][i]!*1048576),read_rate:[12.1,8.6,4.2,1.2,.3][i]!*1048576,write_rate:[3.4,2.1,1.8,.6,.1][i]!*1048576,state:'R',network_rx_rate:[30,80,20,10,5][i]!*1024,network_tx_rate:[15,40,10,5,1][i]!*1024,network_state:'measured'}));
const settings={retention_days:30,cpu_threshold:80,memory_threshold:80,disk_threshold:85,load_threshold:5,tcp_threshold:1000,disk_io_threshold:80,network_threshold:80,network_bandwidth_mbps:1000,network_interface:'eth0',trigger_seconds:60,recovery_seconds:60,revision:1,updated_at:new Date().toISOString()};
async function api<T>(path:string,method='GET',body?:unknown):Promise<T>{
 calls.value.push(`${method} ${path}`);
 if(broken.value)throw new Error('构造监控读取失败；不是实际服务故障');
 if(method!=='GET')throw new Error('参考布局入口不执行写入');
 const now=Math.floor(Date.now()/1000),stamp=new Date().toISOString();
 if(path.startsWith('/monitor/history?')){
  const points=Array.from({length:241},(_,i)=>({sampled_at:now-(240-i)*15,samples:4,failures:0,cpu_percent:20+6*Math.sin(i/4),cpu_user_percent:12+4*Math.sin(i/3),cpu_system_percent:6+2*Math.cos(i/3),memory_percent:36,memory_used:5.8e9+.1e9*Math.sin(i/5),memory_total:16e9,memory_available:10.2e9-.1e9*Math.sin(i/5),disk_percent:28,disk_used:56.3e9,disk_total:200e9,disk_read_rate:(20+10*Math.sin(i))*1e6,disk_write_rate:(10+5*Math.cos(i))*1e6,network_rx_rate:(25+12*Math.sin(i/4))*1e6,network_tx_rate:(7+4*Math.cos(i/5))*1e6,load_1:.72,disk_io_percent:12,network_percent:5,tcp_connections:156}));
  return {points,settings,current:{...points.at(-1)!,cpu_percent:12,memory_used:5.8e9,memory_available:10.2e9},generated_at:stamp} as T;
 }
 if(path==='/monitor/alerts')return {alerts:['cpu','disk','memory','load','network'].map((metric,i)=>({id:(i+1).toString().repeat(32),metric,state:i===2?'resolved':'active',started_at:now-(i+1)*600,last_observed_at:now-i*600,resolved_at:i===2?now-100:0,peak:[92,87,80,5.21,82][i],threshold:[80,85,80,5,80][i]})),events:[]} as T;
 if(path==='/monitor/services')return {services:[]} as T;
 if(path.startsWith('/monitor/processes?'))return {processes:structuredClone(rows),tcp_connections:156,network_scope:'persistent_established_tcp',cpu:{logical_cores:4,frequency_mhz:4000,frequency_source:'proc_cpuinfo',sampled_at:stamp}} as T;
 throw new Error(`参考布局拒绝未知请求 ${method} ${path} ${String(body??'')}`);
}
createApp({setup:()=>()=>h('main',{style:'padding:16px;max-width:1468px;margin:auto;min-width:0'},[
 h('section',{class:'page-heading plain-heading monitor-heading'},[h('div',[h('h1','系统监控'),h('p','实时监控服务器运行状态，掌握系统资源使用情况')])]),
 h(MonitoringManager,{api,ref:manager}),
 h('aside',{'aria-label':'监控构造控制',style:'margin-top:32px;padding:12px;border:1px solid #ccd5df;overflow-wrap:anywhere'},[
  h('p','仅本地构造数据，用于参考布局和交互验收；不是实际监控或原生证明。'),
  h('button',{onClick:()=>{rows[0]!.name='nginx-worker-'+ 'abcdefghijklmnopqrstuvwxyz0123456789'.repeat(4);void manager.value?.refresh();}},'构造长进程名'),
  h('button',{onClick:()=>{rows[0]!.name=names[0]!;void manager.value?.refresh();}},'恢复参考名称'),
  h('button',{onClick:()=>{broken.value=!broken.value;void manager.value?.refresh();}},'切换读取错误'),
  h('button',{onClick:()=>{rows.forEach((r,i)=>{r.state=['R','S','D','Z','?'][i]!;});void manager.value?.refresh();}},'构造不同进程状态'),
  h('button',{onClick:()=>document.documentElement.classList.toggle('dark')},'切换深色'),
  h('output',{'aria-label':'监控请求记录',style:'display:block;white-space:pre-wrap'},calls.value.slice(-20).join('\n')),
  h('output',{'aria-label':'监控写请求数'},String(calls.value.filter(c=>!c.startsWith('GET ')).length)),
  h('div',{'aria-label':'本批截图色块',style:'display:flex;flex-wrap:wrap;gap:8px;margin-top:16px'},['#ff0000','#00ff00','#0000ff','#08ad5b','#f04444','#2387eb','#ffffff','#000000'].map(color=>h('div',{'data-calibration':color,style:{width:'80px',height:'40px',backgroundColor:color,border:'1px solid #bbb'}},[]))),
 ])
])}).use(ElementPlus,{locale:zhCn}).mount('#app');
