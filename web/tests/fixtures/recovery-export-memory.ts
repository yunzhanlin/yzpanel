import { createApp, h } from "vue";
import ElementPlus from "element-plus";
import "element-plus/dist/index.css";
import "../../src/style.css";
import RecoveryExportManager from "../../src/RecoveryExportManager.vue";

// Development-only constructed API responses. No Root endpoint, installed
// panel, real password or successful encryption is supplied by this harness.
const backup = {id:"3".repeat(32),created_at:"2026-11-21T03:00:00Z",schema:66,arch:"amd64"};
const original = {id:"4".repeat(32),backup,native_waf:false,state:"reserved",phase:"waiting_memory",bytes:0,members:0,native_waf_components:0,error:"当前可用内存不足或服务限额无法确认，至少需要384 MiB有效余量。请检查内存后输入原密码继续此任务。",created_at:backup.created_at};
let item = structuredClone(original), mode = "waiting_memory";
const calls:{path:string;method:string;key?:string;hasPassword:boolean}[]=[];
async function api<T>(path:string,method="GET",body?:unknown,key?:string):Promise<T>{
  const input=body as {passphrase?:string}|undefined;
  calls.push({path,method,key,hasPassword:!!input?.passphrase});
  if(method==="GET" && path==="/me") return {username:"memory_fixture"} as T;
  if(method==="GET" && path==="/backups/recovery-exports") return {exports:[structuredClone(item)]} as T;
  if(method==="POST" && path===`/backups/recovery-exports/${original.id}/resume`){
    if(!input?.passphrase || input.passphrase.length<12) throw new Error("原密码格式无效");
    if(mode==="running") item={...item,state:"running",phase:"control",error:""};
    return structuredClone(item) as T;
  }
  throw new Error("组件夹具拒绝未知请求");
}
(window as any).exportMemoryFixture={calls,setMode:(v:string)=>mode=v,setInterrupted:()=>item={...item,state:"interrupted"},originalID:original.id};
createApp({setup:()=>()=>h("main",{style:"max-width:1000px;margin:16px auto;min-width:0;padding:8px;box-sizing:border-box"},[h(RecoveryExportManager,{actor:"memory_fixture",csrf:"memory-fixture-csrf",api,snapshots:[backup]})])}).use(ElementPlus).mount("#app");
