import {createApp,h,ref} from "vue";
import ElementPlus from "element-plus";
import zhCn from "element-plus/es/locale/lang/zh-cn";
import "element-plus/dist/index.css";
import "element-plus/theme-chalk/dark/css-vars.css";
import "../../src/style.css";
import RecoveryImportManager from "../../src/RecoveryImportManager.vue";
import {PanelResponseError} from "../../src/readJSONResponse";

// No real collection, password, Root endpoint or execution fetch is supplied.
// The actual component receives only this in-memory API. Never click restore.
const nativeFetch=window.fetch.bind(window);
window.fetch=(input,init)=>{
 const url=new URL(input instanceof Request?input.url:String(input),location.href);
 if(url.pathname.includes("/api/") || url.pathname.includes("/_recovery/"))
  return Promise.reject(new Error("该本地组件入口禁止实际恢复请求"));
 return nativeFetch(input,init);
};
const id="7".repeat(32),stamp=()=>new Date().toISOString();
const listOrderMode=new URL(location.href).searchParams.get("mode")==="list-order",longNameMode=new URL(location.href).searchParams.get("long")==="1";
const statusMode=new URL(location.href).searchParams.get("mode");
const item={id,name:longNameMode?"recovery-"+"abcdefghijklmnopqrstuvwxyz0123456789".repeat(4)+".age":"observation-fixture.age",bytes:2048,received:2048,sha256:"9".repeat(64),state:"uploaded"};
const ready=()=>({id,state:"complete",updated_at:stamp(),source_schema:66,source_architecture:"amd64",target_architecture:"amd64",target_os:"Debian 12",target_checked_at:stamp(),server_time:stamp(),snapshot_sha256:"8".repeat(64),ready_to_apply:true,destination_applied:false,checks:[{code:"private_fixture",status:"pass",detail:"本地构造预检；不是实际恢复证明"}],components:[],runtimes:[],phases:["私有组件仅显示，不执行恢复"],limitations:[]});
let current=ready(),hold=!listOrderMode,wrong=false,failReads=false,failStageReads=false,dropNextPost=false,failNextPost=false,dropNextStagePost=false;
const stageReads=ref(0),stagePosts=ref(0);
let serverStage={id,state:"verified",phase:"complete",schema:66,architecture:"amd64",members:1,native_waf_components:0,staged_files:3};
const listReads=ref(0),listReleased=ref(0),pendingList:{resolve:(v:unknown)=>void;value:unknown}[]=[];
const pending:{resolve:(v:unknown)=>void;value:unknown}[]=[],reads=ref(0),posts=ref(0),released=ref(0),log=ref<string[]>([]);
async function api<T>(path:string,method="GET",body?:unknown):Promise<T>{
 if(path==="/me" && method==="GET")return {username:"observation_fixture",role:"admin",menu_ids:["backups"],menu_catalog:[{id:"backups"}]} as T;
 if(path==="/backups/recovery-imports" && method==="GET"){
  listReads.value++;
  if(listOrderMode && listReads.value<=2){const value={imports:[{...structuredClone(item),state:"verifying"}]};if(listReads.value===2)return await new Promise<unknown>(resolve=>pendingList.push({resolve,value})) as T;return value as T;}
  return {imports:[structuredClone(item)]} as T;
 }
 if(path===`/backups/recovery-imports/${id}/stage`){
  if(method==="GET"){
   stageReads.value++;
   if(statusMode==="pristine")throw new PanelResponseError(409,"原认证任务不可核对，原材料已保留");
   if(failStageReads)throw new Error("构造认证状态读取失败");
   return structuredClone(serverStage) as T;
  }
  if(method==="POST"){
   if(!(body as {passphrase?:string})?.passphrase || (body as {passphrase:string}).passphrase.length<12)throw new Error("夹具密码格式无效");
   stagePosts.value++;log.value.push(`STAGE POST ${stagePosts.value} original-id`);
   serverStage={id,state:"running",phase:"authenticate",schema:0,architecture:"",members:0,native_waf_components:0,staged_files:0};
   if(dropNextStagePost){dropNextStagePost=false;throw new TypeError("构造认证提交已接收但回复中断");}
   return structuredClone(serverStage) as T;
  }
 }
 if(path===`/backups/recovery-imports/${id}/precheck`){
  if(method==="GET"){
   reads.value++; if(statusMode==="staged-only")throw new PanelResponseError(409,"原预检回执不可核对，原材料已保留"); if(failReads)throw new Error("构造预检状态读取失败"); const v=structuredClone(wrong?{...current,id:"6".repeat(32)}:current);
   log.value.push(`GET ${reads.value} ${v.state}`);
   if(hold)return await new Promise<unknown>(resolve=>pending.push({resolve,value:v})) as T;
   return v as T;
  }
  if(method==="POST"){
   if(!(body as {passphrase?:string})?.passphrase || (body as {passphrase:string}).passphrase.length<12)throw new Error("夹具密码格式无效");
   posts.value++; log.value.push(`POST ${posts.value} original-id`);
   current={id,state:"running",updated_at:stamp(),source_schema:0,ready_to_apply:false,destination_applied:false} as typeof current;
   if(failNextPost){failNextPost=false;current=Object.assign(current,{state:"failed",error:"构造预检失败"});return structuredClone(current) as T;}
   if(dropNextPost){dropNextPost=false;throw new TypeError("构造提交已接收但回复中断");}
   return structuredClone(current) as T;
  }
 }
 throw new Error(`构造入口拒绝请求 ${method} ${path}`);
}
createApp({setup:()=>()=>h("main",{style:"max-width:1100px;margin:16px auto;padding:8px;min-width:0;box-sizing:border-box"},[
 h(RecoveryImportManager,{actor:"observation_fixture",api,csrf:"private-component-only"}),
 h("aside",{"aria-label":"读取次序夹具",style:"border:1px solid #ccd5df;padding:12px;overflow-wrap:anywhere"},[
  h("p","仅本地构造数据，不连接真实面板，不执行恢复。"),
  h("button",{onClick:()=>{const p=pending.shift();if(p){p.resolve(p.value);released.value++;log.value.push("release oldest GET");}}},"仅释放最早预检响应"),
  h("button",{onClick:()=>{current=ready();hold=false;for(const p of pending.splice(0)){p.resolve(p.value);released.value++;}log.value.push("current complete; release remaining GET");}},"让当前预检完成并允许读取"),
  h("button",{onClick:()=>{wrong=!wrong;hold=false;}},"切换错误响应编号"),
  h("button",{onClick:()=>{failReads=!failReads;hold=false;}},"切换预检读取失败"),
  h("button",{onClick:()=>{failStageReads=!failStageReads;hold=false;}},"切换认证读取失败"),
  h("button",{onClick:()=>{dropNextPost=true;hold=false;}},"下次预检提交丢失回复"),
  h("button",{onClick:()=>{failNextPost=true;hold=false;}},"下次预检返回失败记录"),
  h("button",{onClick:()=>{dropNextStagePost=true;}},"下次认证提交丢失回复"),
  h("button",{onClick:()=>{const p=pendingList.shift();if(p){p.resolve(p.value);listReleased.value++;}}},"释放最早列表响应"),
  h("button",{onClick:()=>document.documentElement.classList.toggle("dark")},"切换深色"),
  h("output",{"aria-label":"原编号预检POST次数"},String(posts.value)),
  h("output",{"aria-label":"原编号认证POST次数"},String(stagePosts.value)),
  h("output",{"aria-label":"认证GET次数"},String(stageReads.value)),
  h("output",{"aria-label":"预检GET次数"},String(reads.value)),
  h("output",{"aria-label":"列表GET次数"},String(listReads.value)),
  h("output",{"aria-label":"列表释放次数"},String(listReleased.value)),
  h("output",{"aria-label":"释放读取次数"},String(released.value)),
  h("pre",{"aria-label":"读取次序记录",style:"white-space:pre-wrap"},log.value.join("\n")),
 ])
])}).use(ElementPlus,{locale:zhCn}).mount("#app");
