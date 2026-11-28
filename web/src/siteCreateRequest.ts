export interface SiteCreatePayload {
  name: string; slug: string; domain: string; php_version_id: string;
  php_settings?: {memory_mb:128;max_execution_seconds:60;upload_mb:2;post_mb:8;timezone:'UTC';display_errors:false;max_children:3;max_requests:500;process_manager:'dynamic'|'ondemand'};
}
export interface SiteCreateRequest {
  format:1; actor:string; key:string; payload:SiteCreatePayload;
  state:'prepared'|'unknown'|'registered'; job:string; closed:boolean;
}
const id=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v);
const plain=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v);
const keys=(v:Record<string,unknown>,expected:string[])=>Object.keys(v).length===expected.length&&expected.every(k=>Object.hasOwn(v,k));
export function readSiteCreateRequest(raw:string,actor:string):SiteCreateRequest {
  if(raw.length>8192)throw Error('原建站记录过大，请保留记录并核对任务中心');
  let v:SiteCreateRequest;
  try{v=JSON.parse(raw) as SiteCreateRequest;}catch{throw Error('原建站记录格式损坏，请保留记录并核对任务中心');}
  const p=v?.payload;
  if(!plain(v)||!keys(v,['format','actor','key','payload','state','job','closed'])||v.format!==1||
      typeof actor!=='string'||!actor||actor.length>80||v.actor!==actor||!uuid(v.key)||typeof v.closed!=='boolean'||
      !['prepared','unknown','registered'].includes(v.state)||(v.state==='registered'?!id(v.job):v.job!=='')||
      !plain(p)||!keys(p,['name','slug','domain','php_version_id',...(p.php_version_id?['php_settings']:[])])||
      typeof p.name!=='string'||!p.name.trim()||Array.from(p.name).length>60||/[\x00-\x1f\x7f]/.test(p.name)||
      typeof p.slug!=='string'||!/^[a-z][a-z0-9-]{2,31}$/.test(p.slug)||
      typeof p.domain!=='string'||p.domain.length>253||/[\x00-\x20\x7f]/.test(p.domain)||
      typeof p.php_version_id!=='string'||p.php_version_id!==''&&!/^php-[0-9]+\.[0-9]+\.[0-9]+$/.test(p.php_version_id)) {
    throw Error('原建站记录不可核对，未生成替代编号');
  }
  if(p.php_version_id){
    const s:unknown=p.php_settings, fixed={memory_mb:128,max_execution_seconds:60,upload_mb:2,post_mb:8,timezone:'UTC',display_errors:false,max_children:3,max_requests:500};
    if(!plain(s)||!keys(s,[...Object.keys(fixed),'process_manager'])||Object.entries(fixed).some(([k,value])=>s[k]!==value)||
       !['dynamic','ondemand'].includes(s.process_manager as string))throw Error('原 PHP 建站参数不可核对，请保留原记录');
  }
  return v;
}
export function encodeSiteCreateRequest(value:SiteCreateRequest,actor:string):string {
  const raw=JSON.stringify(value);readSiteCreateRequest(raw,actor);return raw;
}
export const siteCreatePending=(value:SiteCreateRequest|undefined)=>!!value&&!value.closed&&value.state!=='registered';
export async function dispatchSiteCreate(value:SiteCreateRequest,io:{active:()=>boolean;save:(v:SiteCreateRequest)=>void;post:(body:SiteCreatePayload,key:string)=>Promise<unknown>}):Promise<string|undefined>{
  encodeSiteCreateRequest(value,value.actor);
  if(value.closed)throw Error('本页已结束后续提交，请核对原建站任务');
  if(value.state==='registered')return value.job;
  if(!io.active())return;
  const identity=()=>JSON.stringify([value.actor,value.key,value.payload,value.closed]);
  const original=identity(),body=JSON.parse(JSON.stringify(value.payload)) as SiteCreatePayload,key=value.key;
  value.state='prepared';io.save(value);
  if(!io.active())return;
  if(identity()!==original)throw Error('原建站参数在保存期间改变，未发送请求');
  try{
    const reply=await io.post(body,key) as {job_id?:unknown}|null;
    if(!io.active())return;
    if(identity()!==original)throw Error('原建站请求身份变化，请保留原记录');
    if(!reply||!id(reply.job_id))throw Error('建站回执无法核对，请保留原编号');
    value.state='registered';value.job=reply.job_id;io.save(value);return value.job;
  }catch(e){
    if(!io.active())return;
    if(identity()!==original)throw Error('原建站请求身份变化，持久记录保持');
    value.state='unknown';value.job='';io.save(value);
    throw e;
  }
}
