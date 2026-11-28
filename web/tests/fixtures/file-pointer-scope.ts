import {createApp, defineComponent, h, ref, onMounted, onBeforeUnmount} from 'vue';
import ElementPlus from 'element-plus';
import zhCn from 'element-plus/es/locale/lang/zh-cn';
import 'element-plus/dist/index.css';
import '../../src/style.css';
import FileManager from '../../src/FileManager.vue';
import {menuPermissionIDs} from '../../src/menuPermissions';
// Development-only fixture. Every API is in-memory; no fetch, actual panel
// credentials, Core, Root, filesystem removal or restored files exist here.
const a='a'.repeat(32),b='b'.repeat(32),stamp='2026-11-27T08:00:00Z';
const originals=[{id:a,name:'构造站点A',domain:'a.example.test',status:'running'},{id:b,name:'构造站点B',domain:'b.example.test',status:'running'}];
const App=defineComponent({setup(){
 const trace: Record<string,unknown>[]=[];const publishedTrace=ref('[]');
 const publish=()=>{const out=document.getElementById('pointer-event-log');if(out)out.textContent=JSON.stringify(trace);};
 const record=(event:Event)=>{
  if(trace.length>=200)return;
  const target=event.target instanceof Element?event.target:null;
  const input=target instanceof HTMLInputElement?target:null;
  const entry={type:event.type,at:performance.now(),trusted:event.isTrusted,tag:target?.tagName,classes:target?.getAttribute('class'),parentClasses:target?.parentElement?.getAttribute('class'),label:target?.getAttribute('aria-label')||target?.textContent?.slice(0,60),checked:input?.checked,expanded:target?.getAttribute('aria-expanded'),defaultPrevented:event.defaultPrevented,key:event instanceof KeyboardEvent?event.key:undefined,x:event instanceof MouseEvent?event.clientX:undefined,y:event instanceof MouseEvent?event.clientY:undefined};
  trace.push(entry);
  queueMicrotask(()=>{Object.assign(entry,{afterPrevented:event.defaultPrevented,afterChecked:input?.checked,afterExpanded:target?.getAttribute('aria-expanded')});publish();});
 };
 const types=['pointerdown','pointerup','pointercancel','mousedown','mouseup','click','dragstart','dragend','keydown','change','focusin'];
 onMounted(()=>{types.forEach(type=>document.addEventListener(type,record,{capture:true,passive:true}));publish();});
 onBeforeUnmount(()=>types.forEach(type=>document.removeEventListener(type,record,true)));

 const sites=ref([...originals]),csrf=ref('fixture-session-1'),role=ref<'admin'|'viewer'>('admin'),mounted=ref(true),hidden=ref(false);
 const delayed=ref(false),delayedWrites=ref(false),rejectWrite=ref(false),rejectRead=ref(false),badMutation=ref(false);
 const reads=ref<{id:number;site:string;page:number;resolve:(v:unknown)=>void}[]>([]),writes=ref<unknown[]>([]),events=ref<string[]>([]);
 const posts:{resolve:(v:unknown)=>void;reject:(e:Error)=>void;value:unknown}[]=[];let n=0;
 const trashResult=(site:string,page:number)=>({entries:[{id:(site===a?'1':'2').repeat(32),path:site===a?'original-a.txt':'original-b.txt',kind:'file',reason:'delete',deleted_at:stamp,mode:'0644'}],total:21,page});
 const api=async<T>(path:string,method='GET',body?:unknown):Promise<T>=>{
  const u=new URL(path,'http://fixture.invalid'),site=u.pathname.split('/')[2];trace.push({type:'constructed-api',path,method,at:performance.now()});
  if(method==='POST'&&u.pathname.endsWith('/files/action')){
   const action=(body as {action?:string})?.action;if(!['trash','restore','purge'].includes(action||''))throw Error('未定义构造写入');
   writes.value.push({path,body:structuredClone(body),csrf:csrf.value});
   if(delayedWrites.value)return await new Promise<unknown>((resolve,reject)=>posts.push({resolve,reject,value:action==='trash'?{id:'3'.repeat(32),path:(body as {path:string}).path,kind:'file',reason:'delete',deleted_at:stamp,mode:'0644'}:{ok:true}})) as T;
   if(rejectWrite.value)throw Error('构造写入回复丢失；不说明没有执行');
   if(badMutation.value)return {ok:false} as T;
   return (action==='trash'?{id:'3'.repeat(32),path:(body as {path:string}).path,kind:'file',reason:'delete',deleted_at:stamp,mode:'0644'}:{ok:true}) as T;
  }
  if(method!=='GET')throw Error('构造API拒绝 '+method+' '+path);
  if(u.pathname.endsWith('/files/trash')){
   if(rejectRead.value)throw Error('构造回收读取失败');
   const page=Number(u.searchParams.get('page')||'1');events.value.push('trash GET '+site+' '+page);
   if(delayed.value)return await new Promise<unknown>(resolve=>reads.value.push({id:++n,site,page,resolve})) as T;
   return trashResult(site,page) as T;
  }
  if(u.pathname.endsWith('/files'))return {entries:['notes.txt','second.txt'].map(name=>({name,path:name,kind:'file',size:11,mode:'0644',modified_at:stamp})),directory:{name:'public',path:'.',kind:'directory',mode:'0755',modified_at:stamp},total:2,page:1,truncated:false} as T;
  if(u.pathname==='/filesystem')return {entries:[],total:0,page:1,truncated:false} as T;
  if(u.pathname==='/overview')return {disk_used:0,disk_total:1000,disk_available:1000} as T;
  throw Error('构造API未定义 '+path);
 };
 function release(last=false){const item=last?reads.value.pop():reads.value.shift();if(item)item.resolve(trashResult(item.site,item.page));}
 return ()=>h('main',{style:'padding:90px 12px 12px'},[
  h('section',{'aria-label':'构造验收控制',style:hidden.value?'display:none':'position:fixed;inset:0 0 auto;max-height:78px;overflow:auto;z-index:5000;background:white;padding:4px;border:1px solid #ddd;font-size:11px'},[
   h('span','仅内存构造，无真实删除或恢复。'),h('button',{onClick:()=>{hidden.value=true}},'隐藏构造控制'),
   h('button',{onClick:()=>{sites.value=sites.value.filter(x=>x.id!==a)}},'移除构造站点A'),
   h('button',{onClick:()=>{csrf.value+='x'}},'更换构造会话'),
   h('button',{onClick:()=>{role.value=role.value==='admin'?'viewer':'admin'}},'切换构造权限'),
   h('button',{onClick:()=>{mounted.value=!mounted.value}},'挂载或卸载文件管理'),
   h('button',{onClick:()=>{delayed.value=!delayed.value}},'切换回收读取延迟'),
   h('button',{onClick:()=>release()},'释放最早回收回复'),h('button',{onClick:()=>release(true)},'释放最新回收回复'),
   h('button',{onClick:()=>{delayedWrites.value=!delayedWrites.value}},'切换写入延迟'),
   h('button',{onClick:()=>{const item=posts.shift();item?.resolve(item.value)}},'释放写入回复'),
   h('button',{onClick:()=>{posts.shift()?.reject(Error('构造回复丢失；不说明未执行'))}},'拒绝写入回复'),
   h('button',{onClick:()=>{rejectWrite.value=!rejectWrite.value}},'切换写入错误'),
   h('button',{onClick:()=>{rejectRead.value=!rejectRead.value}},'切换回收读取失败'),h('button',{onClick:()=>{badMutation.value=!badMutation.value}},'切换无效操作回执'),
   h('button',{onClick:()=>{publishedTrace.value=JSON.stringify(trace)}},'显示事件记录'),h('button',{onClick:()=>{trace.length=0;publishedTrace.value='[]'}},'清空事件记录'),h('output',{'aria-label':'构造事件记录'},publishedTrace.value),
   h('output',{'aria-label':'构造状态'},JSON.stringify({pending:reads.value.map(({id,site,page})=>({id,site,page})),writes:writes.value,events:events.value,csrf:csrf.value,role:role.value,mounted:mounted.value,delayed:delayed.value,delayedWrites:delayedWrites.value,rejectWrite:rejectWrite.value,rejectRead:rejectRead.value,badMutation:badMutation.value,sites:sites.value.map(x=>x.id)})),
  ]),mounted.value?h(FileManager,{api,sites:sites.value,csrf:csrf.value,initialSiteID:a,access:{role:role.value,menu_ids:[...menuPermissionIDs]}}):h('p','文件管理已卸载')
 ]);
}});
createApp(App).use(ElementPlus,{locale:zhCn}).mount('#app');
