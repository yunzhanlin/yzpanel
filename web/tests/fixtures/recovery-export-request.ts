import { createApp, h, ref } from "vue";
import ElementPlus from "element-plus";
import "element-plus/dist/index.css";
import "../../src/style.css";
import RecoveryExportManager from "../../src/RecoveryExportManager.vue";

// Development-only constructed receiver. It does not contact Core/Root,
// encrypt anything or contain a real recovery password or installed account.
const backup = {id:"a".repeat(32), created_at:"2026-11-27T01:00:00Z", schema:66, arch:"amd64"};
const alternate = {...backup, id:"c".repeat(32)};
const serverKey = "m709-fixture-receiver";
const actor = ref("fixture_owner_A"), mode = ref("disconnect"), quota = ref(false), epoch = ref(0);
const snapshots = ref([backup, alternate]);
const diagnostic = ref("");
const originalSet = Storage.prototype.setItem;
Storage.prototype.setItem = function(key,value) {
  if (quota.value && key.includes(":recovery-export:v1:")) throw new DOMException("constructed quota", "QuotaExceededError");
  return originalSet.call(this,key,value);
};
type Item = {id:string; backup:typeof backup; native_waf:boolean; state:string; phase:string; bytes:number; members:number; native_waf_components:number; created_at:string};
type Receiver = {calls:{actor:string;path:string;key?:string;hasPassword:boolean}[]; exports:Record<string,{actor:string;item:Item}>};
function read():Receiver { return JSON.parse(sessionStorage.getItem(serverKey) || '{"calls":[],"exports":{}}'); }
function write(v:Receiver) { sessionStorage.setItem(serverKey,JSON.stringify(v)); }
const journalKey = () => `panel::recovery-export:v1:${actor.value}`;
let releaseReply: (()=>void) | undefined;
async function api<T>(path:string,method="GET",body?:unknown,key?:string):Promise<T> {
  const owner = actor.value;
  if (method === "GET" && path === "/me") return {username:owner} as T;
  if (method === "GET" && path === "/backups/recovery-exports") return {exports:Object.values(read().exports).filter(v=>v.actor===owner).map(v=>v.item)} as T;
  if (method === "POST" && path === "/backups/recovery-exports" && key) {
    const input = body as {snapshot_id:string;native_waf:boolean;passphrase:string};
    const server = read(), old = server.exports[key];
    server.calls.push({actor:owner,path,key,hasPassword:!!input.passphrase});
    if (!old) server.exports[key] = {actor:owner,item:{id:(Object.keys(server.exports).length+1).toString(16).padStart(32,"0"),backup:input.snapshot_id===backup.id?backup:alternate,native_waf:input.native_waf,state:"succeeded",phase:"complete",bytes:4096,members:2,native_waf_components:0,created_at:backup.created_at}};
    write(server);
    if (!old && mode.value === "disconnect") throw Error("构造接收器已登记，但回复断开");
    if (!old && mode.value === "defer") await new Promise<void>(resolve=>{releaseReply=resolve;});
    return server.exports[key].item as T;
  }
  throw Error("开发夹具拒绝未知 API");
}
setInterval(()=>{
  const v=read(), raw=sessionStorage.getItem(journalKey());
  diagnostic.value=JSON.stringify({actor:actor.value,POSTs:v.calls.length,uniqueExports:Object.keys(v.exports).length,calls:v.calls,journal:raw?JSON.parse(raw):null,passwordPersisted:JSON.stringify(v).includes("fixture-only-password") || !!raw?.includes("fixture-only-password")},null,2);
},200);
const field=(label:string,node:unknown)=>h("label",{style:"display:inline-flex;gap:8px;align-items:center;margin:6px"},[label,node as any]);
createApp({setup:()=>()=>h("main",{style:"max-width:1100px;margin:16px auto;padding:10px;box-sizing:border-box;min-width:0"},[
  h("p",{role:"note"},"开发夹具：构造API与接收器，仅验页面断流接续，不代表真实加密或安装版。"),
  field("验收账号",h("select",{"aria-label":"验收账号",value:actor.value,onChange:(e:Event)=>{actor.value=(e.target as HTMLSelectElement).value;}},["fixture_owner_A","fixture_owner_B","fixture_quota","fixture_invalid","fixture_delayed"].map(v=>h("option",{value:v},v)))),
  field("回复模式",h("select",{"aria-label":"回复模式",value:mode.value,onChange:(e:Event)=>{mode.value=(e.target as HTMLSelectElement).value;}},[h("option",{value:"disconnect"},"首次登记后断流"),h("option",{value:"success"},"正常回执"),h("option",{value:"defer"},"延迟到手动放行")])),
  field("阻止原请求保存",h("input",{type:"checkbox","aria-label":"阻止原请求保存",checked:quota.value,onChange:(e:Event)=>quota.value=(e.target as HTMLInputElement).checked})),
  h("button",{onClick:()=>{snapshots.value=[alternate,backup];}},"切换默认快照"),
  h("button",{onClick:()=>{releaseReply?.();releaseReply=undefined;}},"放行旧回复"),
  h("button",{onClick:()=>{sessionStorage.setItem(journalKey(),'{"broken":true}');epoch.value++;}},"写入损坏记录"),
  h(RecoveryExportManager,{key:epoch.value,actor:actor.value,csrf:`fixture-csrf:${actor.value}`,api,snapshots:snapshots.value}),
  h("pre",{"aria-label":"验收记录",style:"white-space:pre-wrap;overflow-wrap:anywhere;font-size:11px"},diagnostic.value),
])}).use(ElementPlus).mount("#app");
