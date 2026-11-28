export interface ACMEOrderPayload {
 site_id:string;provider:string;email:string;terms_url:string;accept_terms:true;
 auto_renew:boolean;redirect:boolean;expected_domains:string[];
}
export interface ACMEOrderRequest {
 format:1;actor:string;key:string;payload:ACMEOrderPayload;
 state:'prepared'|'unknown'|'registered';job:string;closed:boolean;
}
const plain=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v);
const keys=(v:Record<string,unknown>,list:string[])=>Object.keys(v).length===list.length&&list.every(k=>Object.hasOwn(v,k));
const id=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v);
function domain(v:unknown):v is string {
 if(typeof v!=='string'||v.length>253||!v.includes('.')||!v.split('.').every(s=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)))return false;
 const labels=v.split('.');return !(labels.length===4&&labels.every(s=>/^(?:0|[1-9][0-9]{0,2})$/.test(s)&&Number(s)<=255));
}
export function acmeDomainIntent(domains:string[]):string[]{
 if(!Array.isArray(domains)||!domains.length||domains.length>21||!domains.every(domain)||new Set(domains).size!==domains.length)throw Error('申请域名不可核对，请重新读取网站');
 return [...domains].sort();
}
export function readACMEOrderRequest(raw:string,actor:string):ACMEOrderRequest {
 if(raw.length>16384)throw Error('原证书请求记录过大，请保留编号并核对任务中心');
 let v:ACMEOrderRequest;try{v=JSON.parse(raw) as ACMEOrderRequest;}catch{throw Error('原证书请求记录损坏，请保留记录并核对任务中心');}
 if(!plain(v)||!keys(v,['format','actor','key','payload','state','job','closed'])||v.format!==1||typeof actor!=='string'||!actor||actor.length>80||v.actor!==actor||!uuid(v.key)||typeof v.closed!=='boolean'||!['prepared','unknown','registered'].includes(v.state)||(v.state==='registered'?!id(v.job):v.job!=='')||!plain(v.payload))throw Error('原证书请求不可核对，未生成替代编号');
 const p=v.payload;
 if(!keys(p,['site_id','provider','email','terms_url','accept_terms','auto_renew','redirect','expected_domains'])||!id(p.site_id)||typeof p.provider!=='string'||!/^[a-z][a-z0-9-]{1,39}$/.test(p.provider)||typeof p.email!=='string'||!p.email||p.email.length>254||/[\x00-\x1f\x7f]/.test(p.email)||typeof p.terms_url!=='string'||p.terms_url.length>2048||/[\x00-\x1f\x7f]/.test(p.terms_url)||(!p.terms_url&&p.provider!=='pebble')||p.accept_terms!==true||typeof p.auto_renew!=='boolean'||typeof p.redirect!=='boolean')throw Error('原证书申请参数或条款确认不可核对');
 const domains=acmeDomainIntent(p.expected_domains);if(JSON.stringify(domains)!==JSON.stringify(p.expected_domains))throw Error('原申请域名记录不是已确认的固定顺序');
 return v;
}
export function encodeACMEOrderRequest(value:ACMEOrderRequest,actor:string):string {const raw=JSON.stringify(value);readACMEOrderRequest(raw,actor);return raw;}
export const acmeOrderPending=(v:ACMEOrderRequest|undefined)=>!!v&&!v.closed&&v.state!=='registered';
export async function dispatchACMEOrder(value:ACMEOrderRequest,io:{active:()=>boolean;save:(v:ACMEOrderRequest)=>void;post:(body:ACMEOrderPayload,key:string)=>Promise<unknown>}):Promise<string|undefined>{
 encodeACMEOrderRequest(value,value.actor);if(value.closed)throw Error('本页已结束后续提交，请核对原证书订单');if(value.state==='registered')return value.job;if(!io.active())return;
 const identity=()=>JSON.stringify([value.actor,value.key,value.payload,value.closed]);const original=identity(),body=JSON.parse(JSON.stringify(value.payload)) as ACMEOrderPayload,key=value.key;
 value.state='prepared';io.save(value);if(!io.active())return;if(identity()!==original)throw Error('原申请参数在保存期间改变，未发送请求');
 try {
  const result=await io.post(body,key) as {job_id?:unknown}|null;
  if(!io.active())return;if(identity()!==original)throw Error('原证书请求身份变化，请保留原记录');
  if(!result||!id(result.job_id))throw Error('证书订单回执无法核对，请保留原编号');
  value.job=result.job_id;value.state='registered';io.save(value);return value.job;
 }catch(e){if(!io.active())return;if(identity()!==original)throw Error('原证书请求身份变化，原持久记录保持');value.job='';value.state='unknown';io.save(value);throw e;}
}
