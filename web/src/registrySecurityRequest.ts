export type RegistrySecurityTarget='nginx-waf'|'system-hardening'|'intrusion-prevention';
export interface RegistrySecurityRequest {
  format:1;key:string;actor:string;appID:string;target:RegistrySecurityTarget;name:string;action:'install'|'update';
  body:{expected_version:string;expected_sha256:string;settings?:Record<string,unknown>;review_package?:true};
  state:'prepared'|'unknown'|'registered';job:string;error:string;closed:boolean;
}
const targets:Record<string,string>={'nginx-waf':'nginx-waf','system-hardening':'system-hardening','intrusion-prevention':'anti-intrusion'};
const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v);
const jobID=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const plain=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v)&&(Object.getPrototypeOf(v)===Object.prototype||Object.getPrototypeOf(v)===null);
function jsonValue(v:unknown,depth=0,budget={nodes:0}):boolean{
  if(depth>10||++budget.nodes>16000)return false;
  if(v===null||typeof v==='boolean'||typeof v==='string')return true;
  if(typeof v==='number')return Number.isFinite(v);
  if(Array.isArray(v))return v.every(item=>jsonValue(item,depth+1,budget));
  return plain(v)&&Object.entries(v).every(([key,item])=>!['__proto__','constructor','prototype'].includes(key)&&jsonValue(item,depth+1,budget));
}
function validSettings(target:string,value:unknown):boolean{
  if(!plain(value)||!jsonValue(value)||new TextEncoder().encode(JSON.stringify(value)).length>128*1024)return false;
  const allowed:Record<string,string[]>={
    'system-hardening':['profile'],
    'intrusion-prevention':['max_retry','find_time_minutes','ban_time_minutes'],
    'nginx-waf':['profile','rate_per_second','policy','body','trusted_proxy','body_log_rotation','body_log_retention'],
  };
  // Only current non-credential policy fields may enter the page journal.
  // Native policy validation and package qualification remain server-side.
  return Object.keys(value).every(key=>allowed[target]?.includes(key));
}
function validRequest(v:RegistrySecurityRequest,actor:string):boolean{
  if(!plain(v)||v.format!==1||!uuid(v.key)||typeof actor!=='string'||!actor||actor.length>80||v.actor!==actor||!Object.hasOwn(targets,v.target)||targets[v.target]!==v.appID||typeof v.name!=='string'||!v.name||v.name.length>120||!['install','update'].includes(v.action)||!['prepared','unknown','registered'].includes(v.state)||typeof v.closed!=='boolean'||typeof v.error!=='string'||v.error.length>300)return false;
  if(Object.keys(v).some(k=>!['format','key','actor','appID','target','name','action','body','state','job','error','closed'].includes(k)))return false;
  const b=v.body;
  if(!plain(b)||Object.keys(b).some(k=>!['expected_version','expected_sha256','settings','review_package'].includes(k))||typeof b.expected_version!=='string'||b.expected_version.length>80||!/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(b.expected_version)||typeof b.expected_sha256!=='string'||!/^[a-f0-9]{64}$/.test(b.expected_sha256))return false;
  if(v.action==='install'?(b.review_package!==undefined||!validSettings(v.target,b.settings)):(b.settings!==undefined||(b.review_package!==undefined&&(b.review_package!==true||v.target!=='nginx-waf'))))return false;
  return v.state==='registered'?jobID(v.job):v.job==='';
}
export function readRegistrySecurityRequests(raw:string,actor:string):RegistrySecurityRequest[]{
  if(new TextEncoder().encode(raw).length>512*1024)throw Error('安全软件原请求记录过大，请保留记录并核对任务中心');
  const envelope=JSON.parse(raw) as {format:number;actor:string;requests:RegistrySecurityRequest[]};
  if(!plain(envelope)||Object.keys(envelope).some(k=>!['format','actor','requests'].includes(k))||envelope.format!==1||envelope.actor!==actor||!actor||actor.length>80||!Array.isArray(envelope.requests)||envelope.requests.length>3||!envelope.requests.every(v=>validRequest(v,actor))||new Set(envelope.requests.map(v=>v.target)).size!==envelope.requests.length||new Set(envelope.requests.map(v=>v.key)).size!==envelope.requests.length)throw Error('安全软件原请求记录不可核对，未生成替代编号');
  return envelope.requests;
}
export function encodeRegistrySecurityRequests(requests:readonly RegistrySecurityRequest[],actor:string):string{
  if(typeof actor!=="string"||!actor||actor.length>80||requests.length>3||!requests.every(request=>validRequest(request,actor)))throw Error("安全软件原请求记录不可核对，未发送请求");
  const raw=JSON.stringify({format:1,actor,requests});readRegistrySecurityRequests(raw,actor);return raw;
}
export const registrySecurityPending=(v:RegistrySecurityRequest|undefined)=>!!v&&!v.closed&&v.state!=='registered';
export async function dispatchRegistrySecurityRequest(request:RegistrySecurityRequest,io:{save:()=>void;active:()=>boolean;post:(path:string,body:unknown,key:string)=>Promise<unknown>}):Promise<string|undefined>{
  encodeRegistrySecurityRequests([request],request.actor);
  if(request.closed)throw Error('本页已结束后续提交，请核对原任务');
  if(request.state==='registered')return request.job;
  if(!io.active())return;
  const identity=()=>JSON.stringify({key:request.key,actor:request.actor,appID:request.appID,target:request.target,action:request.action,body:request.body});
  const original=identity(),body=JSON.parse(JSON.stringify(request.body)),key=request.key,path=`/app-registry/${request.appID}/${request.action}`;
  request.state='prepared';request.error='';io.save();
  if(!io.active())return;
  if(identity()!==original)throw Error('原安全软件请求在保存期间变化，未发送请求');
  try{
    const result=await io.post(path,body,key);
    if(!io.active())return;
    if(identity()!==original)throw Error('原安全软件请求身份已变化，请核对任务中心');
    const job=(result as {job_id?:unknown}|null)?.job_id;if(!jobID(job))throw Error('软件回执任务编号不可核对，请保留原编号');
    request.state='registered';request.job=job;request.error='';io.save();return job;
  }catch(error){
    if(!io.active())return;
    if(identity()!==original)throw Error('原安全软件请求身份已变化，持久记录保留');
    // HTTP errors, lost bodies and failed ACK persistence never create a key.
    request.state='unknown';request.job='';request.error=error instanceof Error?error.message.slice(0,300):'原软件请求回复待核对';io.save();throw error;
  }
}
