export type DatabaseCreatePayload =
  | {kind:'instance';name:string;release_id:string;port:number}
  | {kind:'database';name:string;server_id:string};
export interface DatabaseCreateRequest {
  format:1;actor:string;key:string;payload:DatabaseCreatePayload;
  state:'prepared'|'unknown'|'registered';job:string;closed:boolean;
}
const plain=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v);
const keys=(v:Record<string,unknown>,expected:string[])=>Object.keys(v).length===expected.length&&expected.every(k=>Object.hasOwn(v,k));
const job=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v);
export function readDatabaseCreateRequest(raw:string,actor:string):DatabaseCreateRequest {
 if(raw.length>8192)throw Error('原数据库创建记录过大，请保留编号并核对任务中心');
 let v:DatabaseCreateRequest;try{v=JSON.parse(raw) as DatabaseCreateRequest;}catch{throw Error('原数据库创建记录损坏，请保留记录并核对任务中心');}
 if(!plain(v)||!keys(v,['format','actor','key','payload','state','job','closed'])||v.format!==1||typeof actor!=='string'||!actor||actor.length>80||v.actor!==actor||!uuid(v.key)||typeof v.closed!=='boolean'||!['prepared','unknown','registered'].includes(v.state)||(v.state==='registered'?!job(v.job):v.job!=='')||!plain(v.payload))throw Error('原数据库创建记录不可核对，未生成替代编号');
 const p=v.payload;
 if(p.kind==='instance'){
  if(!keys(p,['kind','name','release_id','port'])||typeof p.name!=='string'||!p.name.trim()||p.name!==p.name.trim()||Array.from(p.name).length>40||/[\x00-\x1f\x7f]/.test(p.name)||typeof p.release_id!=='string'||!/^mysql-[0-9]+\.[0-9]+\.[0-9]+$/.test(p.release_id)||!Number.isInteger(p.port)||p.port<13306||p.port>13999)throw Error('原 MySQL 实例参数不可核对');
 }else if(p.kind==='database'){
  if(!keys(p,['kind','name','server_id'])||typeof p.name!=='string'||!/^[a-z][a-z0-9_]{0,31}$/.test(p.name)||!job(p.server_id))throw Error('原数据库参数不可核对');
 }else throw Error('原数据库创建类型不可核对');
 return v;
}
export function encodeDatabaseCreateRequest(value:DatabaseCreateRequest,actor:string):string {const raw=JSON.stringify(value);readDatabaseCreateRequest(raw,actor);return raw;}
export const databaseCreatePending=(v:DatabaseCreateRequest|undefined)=>!!v&&!v.closed&&v.state!=='registered';
export async function dispatchDatabaseCreate(value:DatabaseCreateRequest,io:{active:()=>boolean;save:(v:DatabaseCreateRequest)=>void;post:(path:string,body:unknown,key:string)=>Promise<unknown>}):Promise<string|undefined>{
 encodeDatabaseCreateRequest(value,value.actor);
 if(value.closed)throw Error('本页已结束后续提交，请核对原数据库任务');
 if(value.state==='registered')return value.job;
 if(!io.active())return;
 const identity=()=>JSON.stringify([value.actor,value.key,value.payload,value.closed]);const original=identity(),p=JSON.parse(JSON.stringify(value.payload)) as DatabaseCreatePayload,key=value.key;
 const path=p.kind==='instance'?'/databases/instances':`/databases/instances/${p.server_id}/databases`;
 const body=p.kind==='instance'?{name:p.name,release_id:p.release_id,port:p.port}:{name:p.name};
 value.state='prepared';io.save(value);if(!io.active())return;
 if(identity()!==original)throw Error('原数据库参数在保存期间改变，未发送请求');
 try{
  const reply=await io.post(path,body,key) as {job_id?:unknown}|null;
  if(!io.active())return;
  if(identity()!==original)throw Error('原数据库请求身份变化，请保留原记录');
  if(!reply||!job(reply.job_id))throw Error('创建回执无法核对，请保留原编号');
  value.state='registered';value.job=reply.job_id;io.save(value);return value.job;
 }catch(e){
  if(!io.active())return;
  if(identity()!==original)throw Error('原数据库请求身份变化，原持久记录保持');
  value.state='unknown';value.job='';io.save(value);throw e;
 }
}
