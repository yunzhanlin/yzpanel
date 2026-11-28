import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { dispatchRecoveryExport, encodeRecoveryExportRequest, readRecoveryExportRequest, recoveryExportPending } from '../web/src/recoveryExportRequest.ts';

const password='constructed-recovery-password';
const create=()=>({format:1,actor:'owner',key:randomUUID(),snapshot_id:'a'.repeat(32),native_waf:true,state:'prepared',export_id:'',closed:false});
const reply=v=>({id:'b'.repeat(32),backup:{id:v.snapshot_id},native_waf:v.native_waf,state:'succeeded'});
test('journal binds actor, exact snapshot, WAF scope and original key without a credential',()=>{
  const v=create(), raw=encodeRecoveryExportRequest(v,'owner');
  assert.deepEqual(readRecoveryExportRequest(raw,'owner'),v);
  assert.equal(raw.includes(password),false);
  assert.throws(()=>readRecoveryExportRequest(raw,'other'));
  for(const extra of ['passphrase','password','request_body'])assert.throws(()=>encodeRecoveryExportRequest({...v,[extra]:password},'owner'));
  assert.throws(()=>readRecoveryExportRequest('x'.repeat(4097),'owner'));
});
test('storage failure prevents POST; retry still uses the first key',async()=>{
  const v=create(), key=v.key;let posts=0;
  await assert.rejects(dispatchRecoveryExport(v,password,{active:()=>true,save:()=>{throw Error('quota');},post:async()=>{posts++;}}),/quota/);
  assert.equal(posts,0);assert.equal(v.key,key);
  await dispatchRecoveryExport(v,password,{active:()=>true,save:()=>{},post:async(body,k)=>{posts++;assert.equal(k,key);return reply(v);}});
  assert.equal(posts,1);assert.equal(v.state,'registered');
});
test('accepted-and-completed lost reply survives reload; explicit same-key request yields one export',async()=>{
  let raw='',calls=0;const server=new Map(),first=create();
  const io=v=>({active:()=>true,save:()=>{raw=encodeRecoveryExportRequest(v,'owner');},post:async(body,key)=>{
    calls++;assert.equal(body.passphrase,password);
    if(!server.has(key)){server.set(key,reply(v));throw Error('accepted then disconnected');}
    return server.get(key);
  }});
  await assert.rejects(dispatchRecoveryExport(first,password,io(first)),/disconnected/);
  assert.equal(first.state,'unknown');assert.equal(server.size,1);
  const originalRaw=raw,reloaded=readRecoveryExportRequest(raw,'owner');
  assert.equal(calls,1);assert.equal(raw,originalRaw);assert.equal(recoveryExportPending(reloaded),true);
  await dispatchRecoveryExport(reloaded,password,io(reloaded));
  assert.equal(calls,2);assert.equal(server.size,1);assert.equal(reloaded.key,first.key);assert.equal(reloaded.export_id,'b'.repeat(32));
  assert.equal(raw.includes(password),false);
});
test('wrong export/snapshot/scope/terminal shape cannot confirm an uncertain response',async t=>{
  for(const [name,alter] of Object.entries({id:x=>x.id='invalid',snapshot:x=>x.backup.id='c'.repeat(32),scope:x=>x.native_waf=false,state:x=>x.state='unknown'}))await t.test(name,async()=>{
    const v=create(),r=reply(v);alter(r);let saved;
    await assert.rejects(dispatchRecoveryExport(v,password,{active:()=>true,save:()=>{saved=encodeRecoveryExportRequest(v,'owner');},post:async()=>r}),/身份/);
    assert.equal(readRecoveryExportRequest(saved,'owner').state,'unknown');assert.equal(v.export_id,'');
  });
});
test('failed ACK persistence leaves the earlier same-key record sufficient for explicit continuation',async()=>{
  const v=create();let raw='',writes=0;
  await assert.rejects(dispatchRecoveryExport(v,password,{active:()=>true,save:()=>{if(++writes>1)throw Error('disk quota');raw=encodeRecoveryExportRequest(v,'owner');},post:async()=>reply(v)}),/quota/);
  const old=readRecoveryExportRequest(raw,'owner');assert.equal(old.key,v.key);assert.equal(old.state,'prepared');assert.equal(old.export_id,'');
});
test('owner change before dispatch or while awaiting a reply cannot write into another account',async()=>{
  const v=create();let active=true,posts=0,writes=0,resolve;
  await dispatchRecoveryExport(v,password,{active:()=>active,save:()=>{active=false;},post:async()=>{posts++;}});assert.equal(posts,0);
  active=true;
  const pending=dispatchRecoveryExport(v,password,{active:()=>active,save:()=>{writes++;},post:()=>new Promise(r=>{resolve=r;})});
  assert.equal(writes,1);active=false;resolve(reply(v));await pending;assert.equal(writes,1);assert.equal(v.state,'prepared');
});
test('identity mutation during save is refused before POST',async()=>{
  const v=create();let posts=0;
  await assert.rejects(dispatchRecoveryExport(v,password,{active:()=>true,save:()=>{v.native_waf=false;},post:async()=>{posts++;}}),/保存期间/);
  assert.equal(posts,0);
});
test('closed or registered requests cannot re-dispatch; password byte limits do not weaken Core limits',async()=>{
  let posts=0;const io={active:()=>true,save:()=>{},post:async()=>{posts++;}};
  await assert.rejects(dispatchRecoveryExport({...create(),closed:true},password,io),/结束/);
  await assert.rejects(dispatchRecoveryExport({...create(),state:'registered',export_id:'b'.repeat(32)},password,io),/登记/);
  await assert.rejects(dispatchRecoveryExport(create(),'密'.repeat(100),io),/字节/);
  assert.equal(posts,0);
});
