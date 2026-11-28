import type {ScheduleRunRecord} from './scheduleHistory';

export interface ScheduleRunIntent {
 schedule_id:string;expected_revision:number;name:string;
 kind:'database_backup'|'site_backup'|'log_cleanup'|'admin_script';target_summary:string;
}
export interface ScheduleRunRequest {
 format:1;actor:string;key:string;payload:ScheduleRunIntent;
 state:'prepared'|'unknown'|'registered';run:string;closed:boolean;
}
const object=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v);
const keys=(v:Record<string,unknown>,names:string[])=>Object.keys(v).length===names.length&&names.every(k=>Object.hasOwn(v,k));
const id=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const uuid=(v:unknown)=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v);
export function readScheduleRunRequest(raw:string,actor:string):ScheduleRunRequest {
 if(raw.length>16384)throw Error('原执行请求记录过大，请保留编号并核对执行日志');
 let v:ScheduleRunRequest;try{v=JSON.parse(raw);}catch{throw Error('原执行请求记录损坏，请保留记录并核对执行日志');}
 if(!object(v)||!keys(v,['format','actor','key','payload','state','run','closed'])||v.format!==1||typeof actor!=='string'||!actor||actor.length>80||v.actor!==actor||!uuid(v.key)||typeof v.closed!=='boolean'||!['prepared','unknown','registered'].includes(v.state)||(v.state==='registered'?!id(v.run):v.run!=='')||!object(v.payload))throw Error('原执行请求不可核对，未生成替代编号');
 const p=v.payload;
 if(!keys(p,['schedule_id','expected_revision','name','kind','target_summary'])||!id(p.schedule_id)||!Number.isSafeInteger(p.expected_revision)||p.expected_revision<1||typeof p.name!=='string'||p.name.trim()!==p.name||[...p.name].length<1||[...p.name].length>60||!['database_backup','site_backup','log_cleanup','admin_script'].includes(p.kind)||typeof p.target_summary!=='string'||!p.target_summary||p.target_summary.length>2048)throw Error('原计划编号、修订或目标摘要不可核对');
 return v;
}
export function encodeScheduleRunRequest(v:ScheduleRunRequest,actor:string){const raw=JSON.stringify(v);readScheduleRunRequest(raw,actor);return raw;}
export const scheduleRunPending=(v:ScheduleRunRequest|undefined)=>!!v&&!v.closed&&v.state!=='registered';
export function checkedOriginalScheduleRun(value:unknown,p:ScheduleRunIntent,runID?:string):ScheduleRunRecord & {job_id?:string} {
 const run=value as ScheduleRunRecord & {job_id?:string};
 const time=(v:unknown)=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=0;
 if(!object(run)||!id(run.id)||!['queued','running','succeeded','failed','skipped'].includes(run.state)||!time(run.scheduled_for)||(run.started_at!==undefined&&!time(run.started_at))||(run.finished_at!==undefined&&!time(run.finished_at))||(run.error!==undefined&&typeof run.error!=='string')||(run.log!==undefined&&typeof run.log!=='string'))throw Error('原执行回执无法核对，请保留原编号');
 if(run.schedule_id!==p.schedule_id||run.schedule_name!==p.name||run.trigger!=='manual'||(runID!==undefined&&run.id!==runID)||(run.job_id!==undefined&&run.job_id!==''&&!id(run.job_id)))throw Error('原执行回执身份无法核对，请保留原编号');
 return run;
}
export async function dispatchScheduleRun(value:ScheduleRunRequest,io:{active:()=>boolean;save:(v:ScheduleRunRequest)=>void;post:(path:string,body:{expected_revision:number},key:string)=>Promise<unknown>}):Promise<string|undefined>{
 encodeScheduleRunRequest(value,value.actor);if(value.closed)throw Error('本页已结束后续提交，请核对原执行日志');if(value.state==='registered')return value.run;if(!io.active())return;
 const identity=()=>JSON.stringify([value.actor,value.key,value.payload,value.closed]),original=identity();
 const payload=JSON.parse(JSON.stringify(value.payload)) as ScheduleRunIntent,key=value.key;
 value.state='prepared';io.save(value);if(!io.active())return;if(identity()!==original)throw Error('原计划参数在保存期间改变，未发送请求');
 try{
  const reply=await io.post(`/schedules/${payload.schedule_id}/run`,{expected_revision:payload.expected_revision},key);
  if(!io.active())return;if(identity()!==original)throw Error('原执行请求身份变化，请保留原记录');
  const run=checkedOriginalScheduleRun(reply,payload);
  value.run=run.id;value.state='registered';io.save(value);return value.run;
 }catch(e){if(!io.active())return;if(identity()!==original)throw Error('原执行请求身份变化，原持久记录保持');value.run='';value.state='unknown';io.save(value);throw e;}
}
