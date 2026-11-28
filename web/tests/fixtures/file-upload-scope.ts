import {createApp, defineComponent, h, ref, reactive} from 'vue';
import ElementPlus from 'element-plus';
import zhCn from 'element-plus/es/locale/lang/zh-cn';
import 'element-plus/dist/index.css';
import '../../src/style.css';
import FileManager from '../../src/FileManager.vue';
import {menuPermissionIDs} from '../../src/menuPermissions';
// Development-only real FileManager, constructed in-memory API; no fetch,
// credentials, Core, executor or host filesystem operations.
type UploadCall={url:string;headers:Record<string,string>;name:string;bytes:number;outcome:string};
const uploadCalls=reactive<UploadCall[]>([]);
const abortedURLs=reactive<string[]>([]);
let nextUploadOutcome='network';
const heldXHR:FakeXHR[]=[];
const heldFiles:(()=>void)[]=[];
class FakeXHR {
 upload:{onprogress?:((event:{lengthComputable:boolean;loaded:number;total:number})=>void)}={};
 onload?:()=>void; onerror?:()=>void; onabort?:()=>void; ontimeout?:()=>void;
 status=0; responseText=''; timeout=0; url=''; headers:Record<string,string>={}; aborted=false;
 file?:File;
 open(_method:string,url:string){this.url=url;}
 setRequestHeader(k:string,v:string){this.headers[k]=v;}
 send(file:File){this.file=file;const outcome=nextUploadOutcome;uploadCalls.push({url:this.url,headers:{...this.headers},name:file.name,bytes:file.size,outcome});if(outcome==='hold'){heldXHR.push(this);return;}queueMicrotask(()=>this.finish(outcome));}
 finish(outcome:string){if(this.aborted)return;if(outcome==='network'){this.onerror?.();return;}if(outcome==='timeout'){this.ontimeout?.();return;}this.status=200;this.responseText=outcome==='invalid'?'not-json':JSON.stringify({path:new URL(this.url,location.href).searchParams.get('path'),bytes:this.file!.size,sha256:'1'.repeat(64)});this.onload?.();}
 abort(){if(this.aborted)return;this.aborted=true;abortedURLs.push(this.url);this.onabort?.();}
}
window.XMLHttpRequest=FakeXHR as unknown as typeof XMLHttpRequest;
const a='a'.repeat(32), b='b'.repeat(32),stamp='2026-11-27T08:00:00Z';
const sites=[{id:a,name:'构造站点A',domain:'a.example.test',status:'running'},{id:b,name:'构造站点B',domain:'b.example.test',status:'running'}];
const App=defineComponent({setup(){
 const qaHidden=ref(false);
 const csrf=ref('fixture-session-1'), role=ref<'admin'|'viewer'>('admin'), mounted=ref(true), delayed=ref(true), postDelayed=ref(false), badText=ref(false);
 const reads=ref<{id:number;site:string;path:string;resolve:(v:unknown)=>void}[]>([]),writes=ref<unknown[]>([]),events=ref<string[]>([]);
 const posts:{resolve:(v:unknown)=>void}[]=[];let n=0;
 const api=async<T>(path:string,method='GET',body?:unknown):Promise<T>=>{
  const u=new URL(path,'http://fixture.invalid'),site=u.pathname.split('/')[2];
  if(method==='POST') {writes.value.push({path,body:structuredClone(body),csrf:csrf.value});if(postDelayed.value)await new Promise(resolve=>posts.push({resolve}));return {ok:true} as T;}
  if(u.pathname.endsWith('/files/text')){
   const filename=u.searchParams.get('path')!;
   if(!delayed.value)return {path:filename,content:site===a?'A original\n':'B original\n',sha256:'1'.repeat(64),mode:'0644'} as T;
   return await new Promise<unknown>(resolve=>reads.value.push({id:++n,site,path:filename,resolve})) as T;
  }
  if(u.pathname.endsWith('/files')){const base=u.searchParams.get('path')||'';const entries=[...(!base?[{name:'original-dir',path:'original-dir',kind:'directory',size:0,mode:'0755',modified_at:stamp}]:[]),...['notes.txt','second.txt'].map(name=>({name,path:base?base+'/'+name:name,kind:'file',size:11,mode:'0644',modified_at:stamp}))];return {entries,directory:{name:base||'public',path:base||'.',kind:'directory',mode:'0755',modified_at:stamp},total:entries.length,page:1,truncated:false} as T;}
  if(u.pathname==='/filesystem')return {entries:[],total:0,page:1,truncated:false} as T;
  if(u.pathname==='/overview')return {disk_used:0,disk_total:1000,disk_available:1000} as T;
  throw Error('构造API未定义 '+method+' '+path);
 };
 function chooseFiles(prefix=''){const input=document.querySelector<HTMLInputElement>('input[aria-label="选择上传文件"]')!;const dt=new DataTransfer();for(const name of ['first.txt','second.txt']){const file=new File(['fixture '+name],name);if(prefix)Object.defineProperty(file,'webkitRelativePath',{value:prefix+'/'+name});dt.items.add(file);}input.files=dt.files;input.dispatchEvent(new Event('change',{bubbles:true}));}
 function dropDelayedFile(){const event=new DragEvent('drop',{bubbles:true,cancelable:true});Object.defineProperty(event,'dataTransfer',{value:{items:[{kind:'file',webkitGetAsEntry:()=>({name:'walk.txt',isDirectory:false,isFile:true,file:(success:(file:File)=>void)=>heldFiles.push(()=>success(new File(['walk fixture'],'walk.txt')))})}],files:[],types:['Files'],getData:()=>''}});document.querySelector('.file-manager')!.dispatchEvent(event);events.value.push('delayed drop started');}
 function dropEmptyDirectories(){const items=['empty-one','empty-two'].map(name=>({kind:'file',webkitGetAsEntry:()=>({name,isDirectory:true,isFile:false,createReader:()=>({readEntries:(success:(entries:unknown[])=>void)=>success([])})})}));const event=new DragEvent('drop',{bubbles:true,cancelable:true});Object.defineProperty(event,'dataTransfer',{value:{items,files:[],types:['Files'],getData:()=>''}});document.querySelector('.file-manager')!.dispatchEvent(event);}

 function release(last=false){const item=last?reads.value.pop():reads.value.shift();if(!item)return;events.value.push('release '+item.id+' '+item.site);item.resolve(badText.value?{path:'unrelated.txt',content:'WRONG',sha256:'bad'}:{path:item.path,content:item.site===a?'A original\n':'B original\n',sha256:'1'.repeat(64),mode:'0644'});}
 return ()=>h('main',{style:'padding:12px'},[
  h('section',{'aria-label':'构造验收控制',style:qaHidden.value?'display:none':'position:relative;z-index:3000;background:white;padding:12px;border:1px solid #ddd;overflow-wrap:anywhere'},[
   h('p','仅开发构造：两个内存站点和自有FakeXHR，无网络上传或实际文件写入。'),
   h('button',{onClick:()=>chooseFiles()},'选择构造两文件'),
   h('button',{onClick:()=>chooseFiles('assets/original')},'选择构造嵌套文件'),
   h('button',{onClick:dropEmptyDirectories},'拖入构造空目录'),
   h('button',{onClick:dropDelayedFile},'拖入延迟文件'),
   h('button',{onClick:()=>{heldFiles.shift()?.();events.value.push('released delayed drop')}},'释放拖入遍历'),
   ...['network','success','hold','invalid','timeout'].map(v=>h('button',{onClick:()=>{nextUploadOutcome=v;events.value.push('upload outcome '+v)}},'上传结果 '+v)),
   h('button',{onClick:()=>{heldXHR.shift()?.finish('success');events.value.push('release held upload')}},'释放上传回复'),
   h('button',{onClick:()=>{qaHidden.value=true}},'隐藏构造控制'),
   h('button',{onClick:()=>release()},'释放最早文本回复'),h('button',{onClick:()=>release(true)},'释放最新文本回复'),
   h('button',{onClick:()=>{delayed.value=!delayed.value}},'切换文本延迟'),
   h('button',{onClick:()=>{csrf.value+='x'}},'更换构造会话'),
   h('button',{onClick:()=>{role.value=role.value==='admin'?'viewer':'admin'}},'切换构造权限'),
   h('button',{onClick:()=>{mounted.value=!mounted.value}},'挂载或卸载文件管理'),
   h('button',{onClick:()=>{postDelayed.value=!postDelayed.value}},'切换写入延迟'),
   h('button',{onClick:()=>{posts.shift()?.resolve({ok:true})}},'释放写入回复'),
   h('button',{onClick:()=>{badText.value=!badText.value}},'切换错误文本回复'),
   h('output',{'aria-label':'构造状态'},JSON.stringify({pending:reads.value.map(x=>({id:x.id,site:x.site,path:x.path})),writes:writes.value,events:events.value,uploadCalls:[...uploadCalls],abortedURLs:[...abortedURLs],nextUploadOutcome,heldXHR:heldXHR.length,heldFiles:heldFiles.length,csrf:csrf.value,role:role.value,mounted:mounted.value,delayed:delayed.value,postDelayed:postDelayed.value,badText:badText.value})),
  ]),
  mounted.value?h(FileManager,{api,sites,csrf:csrf.value,initialSiteID:a,access:{role:role.value,menu_ids:[...menuPermissionIDs]}}):h('p','文件管理已卸载'),
 ]);
}});
createApp(App).use(ElementPlus,{locale:zhCn}).mount('#app');
