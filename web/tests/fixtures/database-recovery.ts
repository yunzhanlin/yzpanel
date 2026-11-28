import { createApp, h, ref } from "vue";
import ElementPlus from "element-plus";
import "element-plus/dist/index.css";
import "../../src/style.css";
import DatabaseJobRecovery from "../../src/DatabaseJobRecovery.vue";

// Development-only component harness. These are constructed responses, never
// an installed panel, a canonical Root worker, a real account or a SQL restore.
const job = ref({ id: "1".repeat(32), state: "failed", updated_at: "2026-11-02T00:00:00Z" });
const initial = () => ({job_id:job.value.id, operation_SHA256:"a".repeat(64),task_state:"failed",task_error:"原恢复连接断开",controls:[],can_start:true,can_resume:false,current:{state:"not_dispatched",worker_quiescent:true,recovery:{state:"prepared"}}});
const view = ref<any>(initial());
const calls: {path:string;method:string;body:unknown;key?:string}[] = [];
let failPost = false, readPending = false, release: (()=>void) | undefined;
async function api<T>(path:string, method="GET", body?:unknown, key?:string):Promise<T> {
  calls.push({path,method,body:body ? JSON.parse(JSON.stringify(body)) : undefined,key});
  if(method==="GET") {
    const captured=JSON.parse(JSON.stringify(view.value));
    if(readPending) { readPending=false; await new Promise<void>(r=>release=r); }
    return captured;
  }
  if(failPost) { failPost=false; throw new Error("模拟连接中断"); }
  const request=body as {request_id:string};
  view.value={...view.value,can_start:false,can_resume:false,controls:[...view.value.controls,{id:request.request_id,state:"pending",original_error:"原恢复连接断开"}]};
  return {id:request.request_id} as T;
}
(window as any).restoreFixture={calls, setView:(v:any)=>view.value=v, initial, getView:()=>JSON.parse(JSON.stringify(view.value)),failNextPost:()=>failPost=true,holdNextRead:()=>readPending=true,releaseRead:()=>release?.(), replaceJob:(id:string)=>{job.value={...job.value,id};view.value=initial();}};
createApp({setup:()=>()=>h("main",{style:"max-width:500px;margin:16px auto;background:white;padding:10px;box-sizing:border-box;color:#14263d;font-family:Arial,sans-serif"},[h(DatabaseJobRecovery,{job:job.value,api})])}).use(ElementPlus).mount("#app");
