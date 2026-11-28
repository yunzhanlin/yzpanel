import {createApp,h,ref} from "vue";
import ElementPlus from "element-plus";
import "element-plus/dist/index.css";
import "element-plus/theme-chalk/dark/css-vars.css";
import "../../src/style.css";
import App from "../../src/App.vue";
import RecoveryImportManager from "../../src/RecoveryImportManager.vue";

// Constructed receiver only. Even the offline view imports the full real App;
// all API fetches are intercepted, never sent to Core, Root or an actual host.
const offline=new URL(location.href).searchParams.get("mode")==="offline-app";
const actor=ref("fixture_owner_A"),quota=ref(false),diagnostic=ref(""),mountEpoch=ref(0);
const ids=["7".repeat(32),"8".repeat(32)],hashes=["9".repeat(64),"a".repeat(64)];
const items=ids.map((id,n)=>({id,name:`collection-${n+1}.prset.age`,bytes:2048,received:2048,sha256:hashes[n],state:"uploaded"}));
const serverKey="m710-constructed-receiver";
type Server={calls:{owner:string;id:string;sha:string;token:string;checked:string;hasPassword:boolean}[];records:Record<string,{token:string;sha:string}>};
const receiver=():Server=>JSON.parse(sessionStorage.getItem(serverKey)||'{"calls":[],"records":{}}');
const originalSet=Storage.prototype.setItem;
Storage.prototype.setItem=function(key,value){if(quota.value && key.includes(":recovery-progress:v1:"))throw new DOMException("constructed quota","QuotaExceededError");return originalSet.call(this,key,value);};
const me=(owner:string)=>({username:owner,role:owner==="fixture_viewer"?"viewer":"admin",menu_ids:["backups"],menu_catalog:[{id:"backups"}]});
const authorities:{resolve:(v:unknown)=>void;value:unknown}[]=[],reads:{resolve:(v:unknown)=>void;value:unknown}[]=[];
const precheck=(id:string,owner:string)=>({id,state:"complete",source_schema:66,source_architecture:"amd64",target_architecture:"amd64",target_os:"Debian 12",target_checked_at:new Date().toISOString(),server_time:new Date().toISOString(),snapshot_sha256:hashes[ids.indexOf(id)],ready_to_apply:true,destination_applied:false,checks:[{code:"fixture",status:"pass",detail:`预检来自 ${owner}；构造数据，未执行真实恢复`}],components:[],runtimes:[],phases:[],limitations:[]});
async function api<T>(path:string,method="GET"):Promise<T>{
  const owner=actor.value;
  if(method!=="GET")throw Error("构造API拒绝未列出的写入");
  if(path==="/me"){
    const value=me(owner);
    if(owner==="fixture_authority_late")return await new Promise<unknown>(resolve=>authorities.push({resolve,value})) as T;
    return value as T;
  }
  if(path==="/backups/recovery-imports")return {imports:items} as T;
  for(const id of ids){
    if(path===`/backups/recovery-imports/${id}/stage`)return {id,state:"verified",phase:"complete",schema:66,architecture:"amd64",members:1,native_waf_components:0,staged_files:3} as T;
    if(path===`/backups/recovery-imports/${id}/precheck`){
      const value=precheck(id,owner);
      if(owner==="fixture_read_late")return await new Promise<unknown>(resolve=>reads.push({resolve,value})) as T;
      return value as T;
    }
  }
  throw Error("构造API拒绝未知读取");
}
const nativeFetch=window.fetch.bind(window);
window.fetch=async(input,init)=>{
  const url=new URL(input instanceof Request?input.url:String(input),location.href);
  if(!url.pathname.includes("/api/"))return nativeFetch(input,init);
  if(offline)return new Response('{"error":"constructed Core offline"}',{status:503,headers:{"Content-Type":"application/json"}});
  const match=/^\/api\/backups\/recovery-imports\/([a-f0-9]{32})\/execute$/.exec(url.pathname);
  if(init?.method!=="POST" || !match || !ids.includes(match[1]))throw Error("构造入口阻止其他API请求");
  const body=JSON.parse(String(init.body)),server=receiver(),id=match[1];
  server.calls.push({owner:actor.value,id,sha:body.snapshot_sha256,token:body.progress_token,checked:body.precheck_checked_at,hasPassword:!!body.passphrase});
  const old=server.records[id];
  if(old && (old.token!==body.progress_token || old.sha!==body.snapshot_sha256))throw Error("构造接收器拒绝能力或来源轮换");
  server.records[id]={token:body.progress_token,sha:body.snapshot_sha256};
  sessionStorage.setItem(serverKey,JSON.stringify(server));
  throw new TypeError("构造恢复登记后回复断开");
};
setInterval(()=>{const server=receiver();diagnostic.value=JSON.stringify({actor:actor.value,mode:offline?"full-App-Core-503":"component",POSTs:server.calls.length,uniqueTasks:Object.keys(server.records).length,calls:server.calls,heldAuthorities:authorities.length,heldReads:reads.length,rawJournal:sessionStorage.getItem(`panel::recovery-progress:v1:${actor.value}`),passwordPersisted:JSON.stringify(server).includes("fixture-only-password") || !!sessionStorage.getItem(`panel::recovery-progress:v1:${actor.value}`)?.includes("fixture-only-password")},null,2);},200);
createApp({setup:()=>()=>h("main",{style:"max-width:1100px;margin:16px auto;padding:10px;min-width:0;box-sizing:border-box"},[
  h("p",{role:"note"},"开发夹具：构造API/接收器，完整App离线场景返回503；不连接真实面板，不执行恢复。"),
  !offline?h("aside",{"aria-label":"验收控制",style:"display:flex;gap:10px;flex-wrap:wrap;margin:10px 0"},[
    h("label",["验收账号",h("select",{"aria-label":"验收账号",value:actor.value,onChange:(e:Event)=>actor.value=(e.target as HTMLSelectElement).value},["fixture_owner_A","fixture_owner_B","fixture_viewer","fixture_authority_late","fixture_read_late","fixture_quota","fixture_invalid"].map(v=>h("option",{value:v},v)))]),
    h("label",["阻止进度记录保存",h("input",{type:"checkbox","aria-label":"阻止进度记录保存",checked:quota.value,onChange:(e:Event)=>quota.value=(e.target as HTMLInputElement).checked})]),
    h("button",{onClick:()=>{for(const v of authorities.splice(0))v.resolve(v.value);}},"放行旧权限回复"),
    h("button",{onClick:()=>{for(const v of reads.splice(0))v.resolve(v.value);}},"放行旧预检回复"),
    h("button",{onClick:()=>{sessionStorage.setItem(`panel::recovery-progress:v1:${actor.value}`,'{"broken":true}');mountEpoch.value++;}},"写入损坏进度记录"),
  ]):null,
  h("button",{onClick:()=>document.documentElement.classList.toggle("dark")},"切换深色验收"),
  offline?h(App):h(RecoveryImportManager,{key:mountEpoch.value,actor:actor.value,api,csrf:`fixture-csrf:${actor.value}`}),
  h("pre",{"aria-label":"验收记录",style:"font-size:11px;white-space:pre-wrap;overflow-wrap:anywhere"},diagnostic.value),
])}).use(ElementPlus).mount("#app");
