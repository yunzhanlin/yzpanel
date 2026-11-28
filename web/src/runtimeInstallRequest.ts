export interface RuntimeInstallRequest {
  format: 1; key: string; actor: string; name: string; kind: 'single'|'bundle';
  releases: string[]; state: 'prepared'|'unknown'|'registered'; closed:boolean; jobs: string[]; installed: string[]; error: string;
  legacy_raw?: string;
}
const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v);
const release=(v:unknown):v is string=>typeof v==='string'&&/^[a-z][a-z0-9.-]{1,79}$/.test(v);
const job=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
export function readRuntimeInstallRequest(raw:string,actor:string):RuntimeInstallRequest{
  if(raw.length>16384)throw Error('原安装请求记录过大，请保留记录并核对任务中心');
  const v=JSON.parse(raw) as RuntimeInstallRequest;
  if(!v||v.format!==1||!uuid(v.key)||v.actor!==actor||!actor||actor.length>80||typeof v.name!=='string'||!v.name||v.name.length>120||!['single','bundle'].includes(v.kind)||!Array.isArray(v.releases)||v.releases.length<1||v.releases.length>(v.kind==='single'?1:5)||!v.releases.every(release)||new Set(v.releases).size!==v.releases.length||!['prepared','unknown','registered'].includes(v.state)||typeof v.closed!=='boolean'||typeof v.error!=='string'||v.error.length>300||!Array.isArray(v.jobs)||!Array.isArray(v.installed)||(v.legacy_raw!==undefined&&(typeof v.legacy_raw!=='string'||v.legacy_raw.length>8192)))throw Error('原安装请求记录不可核对，未替换原编号');
  if(v.state==='registered')checkInstallReply(v,{job_ids:v.jobs,installed:v.installed});
  else if(v.jobs.length||v.installed.length)throw Error('未确认记录不能冒充已登记任务');
  return v;
}
export function readLegacyRuntimeBundle(raw:string):{key:string;releases:string[]}{
  if(raw.length>8192)throw Error('旧组合记录过大，请保留原记录');
  const v=JSON.parse(raw),releases=typeof v?.signature==='string'?v.signature.split('|'):[];
  if(!uuid(v?.key)||!releases.length||releases.length>5||!releases.every(release)||new Set(releases).size!==releases.length)throw Error('旧组合记录不可核对，请保留原记录并核对任务中心');
  return {key:v.key,releases};
}
export function checkInstallReply(request:RuntimeInstallRequest,reply:unknown):{jobs:string[];installed:string[]}{
  const v=reply as {job_ids?:unknown;installed?:unknown};
  if(!v||!Array.isArray(v.job_ids)||!v.job_ids.every(job)||new Set(v.job_ids).size!==v.job_ids.length||!Array.isArray(v.installed)||!v.installed.every(id=>request.releases.includes(id))||new Set(v.installed).size!==v.installed.length||v.job_ids.length+v.installed.length!==request.releases.length||(request.kind==='single'&&(v.job_ids.length!==1||v.installed.length!==0)))throw Error('安装回执尚不可核对，请保留原请求编号');
  return {jobs:[...v.job_ids],installed:[...v.installed]};
}
export async function dispatchRuntimeInstall(request:RuntimeInstallRequest,io:{save:(v:RuntimeInstallRequest)=>void;active:()=>boolean;post:(path:string,body:unknown,key:string)=>Promise<unknown>}):Promise<void>{
  readRuntimeInstallRequest(JSON.stringify(request),request.actor);
  if(request.closed)throw Error('本页已结束后续提交，请核对原任务');
  if(request.state==='registered')return;
  if(!io.active())return;
  const identity=()=>JSON.stringify({key:request.key,kind:request.kind,releases:request.releases,actor:request.actor});
  const original=identity();
  request.state='prepared';request.error='';io.save(request);
  let result:unknown;
  try{
    const body=request.kind==='single'?{release_id:request.releases[0]}:{release_ids:[...request.releases]};
    const raw=await io.post(request.kind==='single'?'/runtimes/install':'/runtimes/install-bundle',body,request.key);
    result=request.kind==='single'?{job_ids:[(raw as {job_id?:unknown})?.job_id],installed:[]}:raw;
    if(!io.active())return;
    if(identity()!==original)throw Error('原安装请求身份变化，请核对任务中心');
    const receipt=checkInstallReply(request,result);
    request.jobs=receipt.jobs;request.installed=receipt.installed;request.state='registered';request.error='';io.save(request);
  }catch(e){
    if(!io.active())return;
    if(identity()!==original)throw Error('原安装请求身份变化，原持久记录保持，请核对任务中心');
    // A failed save after a valid ACK leaves the previous prepared key usable.
    // Do not discard the request based on a generic HTTP/status error.
    request.state='unknown';request.jobs=[];request.installed=[];request.error=e instanceof Error?e.message.slice(0,300):'安装回复待核对';io.save(request);
  }
}
