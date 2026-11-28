import { createApp, h } from "vue";
import ElementPlus from "element-plus";
import "element-plus/dist/index.css";
import IntrusionRecovery from "../../src/IntrusionRecovery.vue";

// Development-only constructed responses; not an installed panel or native
// service/recovery acceptance. No HTTP endpoint or production fault hook.
const initial = () => ({format:1,state_known:false,pending:null,detail:"后端恢复事务已关闭；当前状态未完整核对，历史回执不代表已安装或健康",history:Array.from({length:12},(_,i)=>({id:(i+1).toString(16).padStart(32,"0"),sha256:"a".repeat(64),state:i===0?"target_backend_recovered":"previous_backend_recovered",finished_at:"2026-11-21T03:00:00Z",detail:"事务已经闭合，当前防护须另行核对",recovery_job_id:(i+101).toString(16).padStart(32,"0")}))});
let view:any=initial(), failed=false;
const calls:{path:string;method:string}[]=[], jobs:string[]=[];
async function api<T>(path:string,method="GET"):Promise<T>{calls.push({path,method});if(failed){failed=false;throw new Error("读取恢复历史失败");}return structuredClone(view);}
(window as any).intrusionFixture={calls,jobs,initial,setView:(v:any)=>view=v,failNext:()=>failed=true};
createApp({setup:()=>()=>h("main",{style:"max-width:900px;margin:16px auto;background:white;padding:12px;box-sizing:border-box;min-width:0;color:#14263d;font:14px Arial,sans-serif"},[h(IntrusionRecovery,{api,onJob:async(id:string)=>{jobs.push(id);}})])}).use(ElementPlus).mount("#app");
