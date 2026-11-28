import {createApp,defineComponent,h,ref} from 'vue';
import ElementPlus from 'element-plus';
import zhCn from 'element-plus/es/locale/lang/zh-cn';
import 'element-plus/dist/index.css';
import '../../src/style.css';
import FileManager from '../../src/FileManager.vue';
import {menuPermissionIDs} from '../../src/menuPermissions';
// Private in-memory API, no fetch, Core/Root, WebDAV, SMTP or messages sent.
const a='a'.repeat(32),b='b'.repeat(32),r1='1'.repeat(32),r2='2'.repeat(32),stamp='2026-11-27T08:00:00Z';
const sites=[{id:a,name:'构造站点A',domain:'a.example.test',status:'running'},{id:b,name:'构造站点B',domain:'b.example.test',status:'running'}];
const remotes=[{id:r1,name:'远端一',enabled:true,base_url:'https://dav1.example.test/'},{id:r2,name:'远端二',enabled:true,base_url:'https://dav2.example.test/'}];
const smtp={host:'smtp.example.test',port:587,mode:'starttls',username:'fixture',from:'panel@example.test',enabled:true,has_password:true,updated_at:stamp};
const App=defineComponent({setup(){
 const csrf=ref('fixture-session-1'),role=ref<'admin'|'viewer'>('admin'),mounted=ref(true),hidden=ref(false),holdWrites=ref(false),holdShares=ref(false),holdSMTP=ref(false),bad=ref(false),failLists=ref(false);
 const pending=ref<{id:number;kind:string;path:string;resolve:(v:unknown)=>void;reply:unknown}[]>([]),writes=ref<{path:string;method:string;body:unknown}[]>([]),events=ref<string[]>([]);let n=0,shareN=0;
 const shares:{id:string;site_id:string;path:string;name:string;bytes:number;sha256:string;expires_at:number;created_at:string;revoked_at:number;downloads:number}[]=[];
 function defer(kind:string,path:string,reply:unknown){return new Promise<unknown>(resolve=>pending.value.push({id:++n,kind,path,resolve,reply}));}
 const api=async<T>(path:string,method='GET',body?:unknown):Promise<T>=>{
  const u=new URL(path,'http://fixture.invalid'),site=u.pathname.split('/')[2];
  if(method!=='GET'){
   writes.value.push({path,method,body:structuredClone(body)});let reply:unknown={ok:true};const input=body as Record<string,unknown>;
   if(path.endsWith('/cloud-upload'))reply=bad.value?{remote_path:'https://wrong.example.test/unrelated',bytes:9,sha256:'bad'}:{remote_path:`https://${input.remote_id===r2?'dav2':'dav1'}.example.test/files/${site}/${input.path}`,bytes:11,sha256:'1'.repeat(64)};
   if(path.endsWith('/files/shares')&&method==='POST'){const token=String(++shareN).padStart(43,'A');const item={id:String(shareN).padStart(32,'0'),site_id:site,path:String(input.path),name:String(input.path).split('/').at(-1)!,bytes:11,sha256:'1'.repeat(64),expires_at:Math.floor(Date.now()/1000)+Number(input.expires_hours)*3600,created_at:new Date().toISOString(),revoked_at:0,downloads:0};shares.push(item);reply={share:bad.value?{...item,site_id:b}:item,url_path:'/share/'+token,public_url:'http://127.0.0.1:19138/share/'+token};}
   if(path==='/mail/smtp')reply={...smtp,...input,has_password:true};
   if(method==='DELETE'){const item=shares.find(x=>path.endsWith('/'+x.id)&&x.site_id===site);if(item)item.revoked_at=Math.floor(Date.now()/1000);}
   return (holdWrites.value?await defer('write',path,reply):reply) as T;
  }
  if(path==='/backups/remotes')return await defer('remotes',path,{remotes}) as T;
  if(path==='/mail/smtp')return (holdSMTP.value?await defer('smtp',path,smtp):smtp) as T;
  if(path.endsWith('/files/shares')){if(failLists.value)throw Error('构造分享列表暂不可用');const reply=shares.filter(x=>x.site_id===site).map(x=>({...x}));return (holdShares.value?await defer('shares',path,reply):reply) as T;}
  if(u.pathname==='/filesystem')return {entries:[],total:0,page:1,truncated:false} as T;
  if(u.pathname==='/overview')return {disk_used:0,disk_total:1000,disk_available:1000} as T;
  if(u.pathname.endsWith('/files'))return {entries:['notes.txt','second.txt'].map(name=>({name,path:name,kind:'file',size:11,mode:'0644',modified_at:stamp})),directory:{name:'public',path:'.',kind:'directory',mode:'0755',modified_at:stamp},total:2,page:1,truncated:false} as T;
  throw Error('构造API未定义 '+method+' '+path);
 };
 function release(last=false){const item=last?pending.value.pop():pending.value.shift();if(item){events.value.push('release '+item.id+' '+item.kind);item.resolve(item.reply);}}
 return ()=>h('main',{style:'padding:100px 12px 12px'},[
  h('section',{'aria-label':'构造验收控制',style:hidden.value?'display:none':'position:fixed;top:0;left:0;right:0;max-height:80px;overflow:auto;z-index:3000;background:white;padding:6px;overflow-wrap:anywhere'},[
   h('p','仅构造API，不连接WebDAV/SMTP，不发送邮件。'),
   h('button',{onClick:()=>release()},'释放最早回复'),h('button',{onClick:()=>release(true)},'释放最新回复'),
   h('button',{onClick:()=>{holdWrites.value=!holdWrites.value}},'切换写入延迟'),
   h('button',{onClick:()=>{holdShares.value=!holdShares.value}},'切换分享列表延迟'),
   h('button',{onClick:()=>{holdSMTP.value=!holdSMTP.value}},'切换SMTP读取延迟'),
   h('button',{onClick:()=>{csrf.value+='x'}},'更换构造会话'),h('button',{onClick:()=>{role.value=role.value==='admin'?'viewer':'admin'}},'切换构造权限'),
   h('button',{onClick:()=>{mounted.value=!mounted.value}},'挂载或卸载文件管理'),h('button',{onClick:()=>{bad.value=!bad.value}},'切换错误回执'),h('button',{onClick:()=>{failLists.value=!failLists.value}},'切换列表读取失败'),h('button',{onClick:()=>{hidden.value=true}},'隐藏构造控制'),
   h('output',{'aria-label':'构造状态'},JSON.stringify({pending:pending.value.map(({id,kind,path})=>({id,kind,path})),writes:writes.value,events:events.value,csrf:csrf.value,role:role.value,mounted:mounted.value,holdWrites:holdWrites.value,holdShares:holdShares.value,holdSMTP:holdSMTP.value,bad:bad.value,failLists:failLists.value})),
  ]),mounted.value?h(FileManager,{api,sites,csrf:csrf.value,initialSiteID:a,access:{role:role.value,menu_ids:[...menuPermissionIDs]}}):h('p','文件管理已卸载'),
 ]);
}});
createApp(App).use(ElementPlus,{locale:zhCn}).mount('#app');
