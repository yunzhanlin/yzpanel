import {createApp, defineComponent, h, ref} from 'vue';
import ElementPlus from 'element-plus';
import zhCn from 'element-plus/es/locale/lang/zh-cn';
import 'element-plus/dist/index.css';
import '../../src/style.css';
import FileManager from '../../src/FileManager.vue';
import {menuPermissionIDs} from '../../src/menuPermissions';
// Development-only real FileManager, constructed in-memory API; no fetch,
// credentials, Core, executor or host filesystem operations.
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
  if(u.pathname.endsWith('/files'))return {entries:['notes.txt','second.txt'].map(name=>({name,path:name,kind:'file',size:11,mode:'0644',modified_at:stamp})),directory:{name:'public',path:'.',kind:'directory',mode:'0755',modified_at:stamp},total:2,page:1,truncated:false} as T;
  if(u.pathname==='/filesystem')return {entries:[],total:0,page:1,truncated:false} as T;
  if(u.pathname==='/overview')return {disk_used:0,disk_total:1000,disk_available:1000} as T;
  throw Error('构造API未定义 '+method+' '+path);
 };
 function release(last=false){const item=last?reads.value.pop():reads.value.shift();if(!item)return;events.value.push('release '+item.id+' '+item.site);item.resolve(badText.value?{path:'unrelated.txt',content:'WRONG',sha256:'bad'}:{path:item.path,content:item.site===a?'A original\n':'B original\n',sha256:'1'.repeat(64),mode:'0644'});}
 return ()=>h('main',{style:'padding:12px'},[
  h('section',{'aria-label':'构造验收控制',style:qaHidden.value?'display:none':'position:relative;z-index:3000;background:white;padding:12px;border:1px solid #ddd;overflow-wrap:anywhere'},[
   h('p','仅开发构造：两个内存站点，无真实API或文件写入。'),
   h('button',{onClick:()=>{qaHidden.value=true}},'隐藏构造控制'),
   h('button',{onClick:()=>release()},'释放最早文本回复'),h('button',{onClick:()=>release(true)},'释放最新文本回复'),
   h('button',{onClick:()=>{delayed.value=!delayed.value}},'切换文本延迟'),
   h('button',{onClick:()=>{csrf.value+='x'}},'更换构造会话'),
   h('button',{onClick:()=>{role.value=role.value==='admin'?'viewer':'admin'}},'切换构造权限'),
   h('button',{onClick:()=>{mounted.value=!mounted.value}},'挂载或卸载文件管理'),
   h('button',{onClick:()=>{postDelayed.value=!postDelayed.value}},'切换写入延迟'),
   h('button',{onClick:()=>{posts.shift()?.resolve({ok:true})}},'释放写入回复'),
   h('button',{onClick:()=>{badText.value=!badText.value}},'切换错误文本回复'),
   h('output',{'aria-label':'构造状态'},JSON.stringify({pending:reads.value.map(x=>({id:x.id,site:x.site,path:x.path})),writes:writes.value,events:events.value,csrf:csrf.value,role:role.value,mounted:mounted.value,delayed:delayed.value,postDelayed:postDelayed.value,badText:badText.value})),
  ]),
  mounted.value?h(FileManager,{api,sites,csrf:csrf.value,initialSiteID:a,access:{role:role.value,menu_ids:[...menuPermissionIDs]}}):h('p','文件管理已卸载'),
 ]);
}});
createApp(App).use(ElementPlus,{locale:zhCn}).mount('#app');
