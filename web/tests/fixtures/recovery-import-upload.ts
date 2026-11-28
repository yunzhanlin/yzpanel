import {createApp,h,ref} from "vue";
import ElementPlus from "element-plus";
import zhCn from "element-plus/es/locale/lang/zh-cn";
import "element-plus/dist/index.css";
import "../../src/style.css";
import RecoveryImportManager from "../../src/RecoveryImportManager.vue";
import {sha256} from "../../src/sha256";
import type {RecoveryImportReceipt} from "../../src/recoveryImportUpload";

// Only the file selected for this local fixture is read. No upload requests
// leave this in-memory adapter, and no recovery execution endpoint is allowed.
const mode=new URL(location.href).searchParams.get('mode')??'hold';
const originalBytes=new TextEncoder().encode('panel-upload-v1\n'),hash=sha256(originalBytes);
const selected=ref('尚未选择构造文件');
const selections=[['选择构造原文件','original.prset.age',originalBytes],['选择构造不同名称文件','other.prset.age',originalBytes],['选择构造不同大小文件','original.prset.age',new Uint8Array(3)]] as const;
document.addEventListener('click',event=>{
 const button=(event.target as Element).closest?.('.m688-file-control');
 if(!button)return;
 const entry=selections.find(v=>v[0]===button.textContent),input=document.querySelector<HTMLInputElement>('input[type=file]');
 if(!entry || !input || input.disabled)return;
 const data=new DataTransfer();data.items.add(new File([entry[2]],entry[1]));input.files=data.files;input.dispatchEvent(new Event('change',{bubbles:true}));
 selected.value=`${entry[1]} · ${entry[2].length} 字节`;
 if(new URL(location.href).searchParams.has('compact') && entry[0]==='选择构造原文件')document.querySelectorAll<HTMLElement>('.m688-file-control').forEach(b=>{b.style.display='none';});
},true);
// IAB's filechooser event can be unavailable. These explicit fixture controls
// exercise the real input change handler; they do not prove the OS picker.
new MutationObserver(()=>{
 const input=document.querySelector<HTMLInputElement>('input[type=file]');
 if(!input || input.parentElement?.querySelector('.m688-file-control'))return;
 for(const [label] of selections){
  const button=document.createElement('button');button.type='button';button.className='m688-file-control';button.textContent=label;
  input.insertAdjacentElement('afterend',button);
 }
}).observe(document.body,{childList:true,subtree:true});
let server:RecoveryImportReceipt={id:'a'.repeat(32),name:'original.prset.age',bytes:originalBytes.length,sha256:hash,received:mode==='resume'?4:0,state:'receiving'};
const reservations=ref(0),reads=ref(0),chunks=ref(0),log=ref<string[]>([]),mounted=ref(true),release=ref<(()=>void)>();
const transferBytes:number[]=[];
const nativeFetch=window.fetch.bind(window);
let lost=false;
window.fetch=async(input,init)=>{
 const url=new URL(input instanceof Request?input.url:String(input),location.href);
 if(url.pathname.includes('/_recovery/'))throw new Error('构造入口禁止执行恢复');
 if(!url.pathname.includes('/api/'))return nativeFetch(input,init);
 if(url.pathname!==`/api/backups/recovery-imports/${server.id}/upload` || init?.method!=='POST' || !(init.body instanceof Blob))throw new Error('构造入口禁止其他实际API请求');
 const offset=Number(url.searchParams.get('offset')),data=new Uint8Array(await init.body.arrayBuffer());
 if(offset!==server.received || data.length>32*1024*1024 || sha256(data)!==url.searchParams.get('sha256') || data.some((v,i)=>v!==originalBytes[offset+i]))throw new Error('构造分块原字节或摘要不一致');
 chunks.value++;transferBytes.push(...data);log.value.push(`CHUNK ${server.id} offset=${offset} bytes=${data.length} sha256=${sha256(data)}`);
 server={...server,received:offset+data.length,state:mode==='failed'?'verify_failed':'verifying'};
 if(mode==='lost' && !lost){lost=true;log.value.push('reply lost after in-memory acceptance');throw new TypeError('构造分块已接收但回复中断');}
 const value=mode==='foreign'?{...server,id:'b'.repeat(32)}:server;
 return new Response(JSON.stringify(value),{status:200,headers:{'Content-Type':'application/json'}});
};
async function api<T>(path:string,method='GET',body?:unknown):Promise<T>{
 if(path==='/me')return {username:'upload_fixture',role:'admin',menu_ids:['backups'],menu_catalog:[{id:'backups'}]} as T;
 if(path==='/backups/recovery-imports' && method==='GET')return {imports:reservations.value || mode==='resume'?[{...server}]:[]} as T;
 if(path==='/backups/recovery-imports' && method==='POST'){
  reservations.value++;
  const v=body as Pick<RecoveryImportReceipt,'id'|'name'|'bytes'|'sha256'>;
  if(reservations.value===1 && mode!=='resume')server={...server,...v};
  if(v.id!==server.id || v.name!==server.name || v.bytes!==server.bytes || v.sha256!==server.sha256)throw new Error('构造原登记发生改变');
  log.value.push(`RESERVE ${v.id} ${v.name} bytes=${v.bytes}`);
  if(mode==='hold')await new Promise<void>(resolve=>{release.value=()=>{release.value=undefined;resolve();};});
  return {...server} as T;
 }
 if(path===`/backups/recovery-imports/${server.id}` && method==='GET'){reads.value++;log.value.push(`GET ${server.id} received=${server.received}`);return {...server} as T;}
 throw new Error(`构造入口拒绝 ${method} ${path}`);
}
createApp({setup:()=>()=>h('main',{style:'max-width:1100px;margin:16px auto;padding:8px;min-width:0;box-sizing:border-box'},[
 mounted.value?h(RecoveryImportManager,{actor:'upload_fixture',api,csrf:'fixture-only'}):h('p','组件已卸载，不自动继续传输。'),
 h('aside',{'aria-label':'传输构造控制',style:'position:relative;border:1px solid #ccd5df;padding:12px;background:var(--card);overflow-wrap:anywhere'},[
  h('p','仅构造接收端：不会上传到面板，不是真实 age 集合或恢复证明。'),
  h('p',`构造原文件 SHA-256：${hash}`),
  h('button',{style:'position:fixed;bottom:12px;right:16px;z-index:5000',disabled:!release.value,onClick:()=>release.value?.()},'释放原登记回复'),
  h('button',{style:'position:fixed;bottom:12px;left:16px;z-index:5000',onClick:()=>{mounted.value=false;}},'卸载本轮导入组件'),
  h('button',{onClick:()=>document.documentElement.classList.toggle('dark')},'切换深色'),
  h('output',{'aria-label':'登记POST次数'},String(reservations.value)),
  h('output',{'aria-label':'原编号GET次数'},String(reads.value)),
  h('output',{'aria-label':'分块POST次数'},String(chunks.value)),
  h('output',{'aria-label':'已接收构造字节'},String(transferBytes.length)),
  h('output',{'aria-label':'构造文件选择'},selected.value),
  h('pre',{'aria-label':'固定原编号传输记录',style:'white-space:pre-wrap'},log.value.join('\n')),
 ])
])}).use(ElementPlus,{locale:zhCn}).mount('#app');
