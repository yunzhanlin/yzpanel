import test from 'node:test';
import assert from 'node:assert/strict';
import { bindRecoveryProgressLink, dispatchRecoveryExecution, encodeRecoveryProgressLinks, readRecoveryProgressLinks, recoveryProgressPath, recoveryProgressStoragePrefix } from '../web/src/recoveryProgressLinks.ts';
const actor='owner',id='1'.repeat(32),snapshot='2'.repeat(64),token='3'.repeat(64),password='constructed-recovery-password';
const link=()=>({id,snapshot_sha256:snapshot,token});
const stamp='2026-11-27T01:00:00Z';
test('entry namespace accepts only panel entry forms and never an arbitrary path or origin',()=>{
  assert.equal(recoveryProgressStoragePrefix(''),'panel::recovery-progress:v1:');
  assert.notEqual(recoveryProgressStoragePrefix('/Abcd1234'),recoveryProgressStoragePrefix('/Other1234'));
  for(const entry of ['https://foreign.invalid','/../other','/short','/Abcd1234/extra','//Abcd1234'])assert.throws(()=>recoveryProgressStoragePrefix(entry));
});
test('reload and switching import IDs preserve the original source and progress capability',()=>{
  let generated=0;
  const first=bindRecoveryProgressLink([],actor,id,snapshot,()=>{generated++;return token;});
  const raw=encodeRecoveryProgressLinks(first.links,actor),loaded=readRecoveryProgressLinks(raw,actor);
  const second=bindRecoveryProgressLink(loaded,actor,'4'.repeat(32),'5'.repeat(64),()=>{generated++;return '6'.repeat(64);});
  const original=bindRecoveryProgressLink(second.links,actor,id,snapshot,()=>{generated++;return '7'.repeat(64);});
  assert.equal(generated,2);assert.equal(original.link.token,token);assert.equal(original.links.length,2);
  assert.equal(recoveryProgressPath(original.link),`/_recovery/${id}/${token}`);
  assert.equal(raw.includes(password),false);
});
test('different snapshot cannot rotate the old capability or mutate the journal',()=>{
  const links=[link()],before=encodeRecoveryProgressLinks(links,actor);let entropy=0;
  assert.throws(()=>bindRecoveryProgressLink(links,actor,id,'4'.repeat(64),()=>{entropy++;return token;}),/摘要/);
  assert.equal(entropy,0);assert.equal(encodeRecoveryProgressLinks(links,actor),before);
});
test('foreign actor, credentials, paths, malformed tokens and duplicate IDs/tokens are refused',async t=>{
  const raw=encodeRecoveryProgressLinks([link()],actor);assert.throws(()=>readRecoveryProgressLinks(raw,'other'));
  for(const [name,alter] of Object.entries({passphrase:v=>v.passphrase=password,url:v=>v.path='https://foreign.invalid',id:v=>v.id='../other',token:v=>v.token='4'.repeat(63),snapshot:v=>v.snapshot_sha256='x'.repeat(64)}))await t.test(name,()=>{
    const v=link();alter(v);assert.throws(()=>encodeRecoveryProgressLinks([v],actor));
  });
  assert.throws(()=>encodeRecoveryProgressLinks([link(),{...link(),token:'4'.repeat(64)}],actor));
  assert.throws(()=>encodeRecoveryProgressLinks([link(),{...link(),id:'4'.repeat(32)}],actor));
  assert.throws(()=>readRecoveryProgressLinks('x'.repeat(32769),actor));
});
test('capacity refusal preserves all old records and does not allocate new entropy',()=>{
  const links=Array.from({length:50},(_,n)=>({id:(n+1).toString(16).padStart(32,'0'),snapshot_sha256:snapshot,token:(n+1).toString(16).padStart(64,'0')}));
  const raw=encodeRecoveryProgressLinks(links,actor);let entropy=0;
  assert.throws(()=>bindRecoveryProgressLink(links,actor,'f'.repeat(32),snapshot,()=>{entropy++;return token;}),/50/);
  assert.equal(entropy,0);assert.equal(encodeRecoveryProgressLinks(links,actor),raw);
  assert.equal(bindRecoveryProgressLink(links,actor,links[0].id,snapshot,()=>{throw Error('not needed');}).link.token,links[0].token);
});
test('storage failure prevents restore POST; successful persistence contains no password',async()=>{
  let posts=0,raw='';
  await assert.rejects(dispatchRecoveryExecution(link(),stamp,password,{active:()=>true,save:()=>{throw Error('quota');},post:async()=>{posts++;}}),/quota/);
  assert.equal(posts,0);
  await dispatchRecoveryExecution(link(),stamp,password,{active:()=>true,save:()=>{raw=encodeRecoveryProgressLinks([link()],actor);},post:async body=>{posts++;assert.equal(body.passphrase,password);return {id,state:'queued'};}});
  assert.equal(posts,1);assert.equal(raw.includes(password),false);
});
test('unknown reply and explicit recheck retain one progress link, without automatic dispatch',async()=>{
  let raw='',calls=[];const original=link();
  const io={active:()=>true,save:()=>{raw=encodeRecoveryProgressLinks([original],actor);},post:async body=>{calls.push({...body});throw TypeError('accepted then disconnected');}};
  await assert.rejects(dispatchRecoveryExecution(original,stamp,password,io),/disconnected/);
  const loaded=readRecoveryProgressLinks(raw,actor);assert.equal(calls.length,1);
  const current=bindRecoveryProgressLink(loaded,actor,id,snapshot,()=>{throw Error('no new capability');});
  await dispatchRecoveryExecution(current.link,'2026-11-27T01:01:00Z',password,{...io,post:async body=>{calls.push({...body});return {id,state:'running'};}});
  assert.equal(calls.length,2);assert.equal(calls[0].progress_token,calls[1].progress_token);assert.equal(calls[0].snapshot_sha256,calls[1].snapshot_sha256);
  assert.notEqual(calls[0].precheck_checked_at,calls[1].precheck_checked_at); // New explicit precheck; never a silent replay.
});
test('session change during persistence or awaited reply cannot dispatch or accept old results',async()=>{
  let active=true,posts=0,resolve;
  await dispatchRecoveryExecution(link(),stamp,password,{active:()=>active,save:()=>{active=false;},post:async()=>{posts++;}});assert.equal(posts,0);
  active=true;
  const pending=dispatchRecoveryExecution(link(),stamp,password,{active:()=>active,save:()=>{},post:()=>new Promise(r=>{resolve=r;})});
  active=false;resolve({id,state:'running'});assert.equal(await pending,undefined);
});
test('mutated or foreign response bindings and oversized passwords never count as accepted',async()=>{
  const v=link();let posts=0;
  await assert.rejects(dispatchRecoveryExecution(v,stamp,password,{active:()=>true,save:()=>{v.token='4'.repeat(64);},post:async()=>{posts++;}}),/改变/);assert.equal(posts,0);
  for(const value of [{id:'4'.repeat(32),state:'queued'},{id,state:'not-a-phase'}])await assert.rejects(dispatchRecoveryExecution(link(),stamp,password,{active:()=>true,save:()=>{},post:async()=>value}),/身份/);
  await assert.rejects(dispatchRecoveryExecution(link(),stamp,'密'.repeat(100),{active:()=>true,save:()=>{},post:async()=>{posts++;}}),/格式/);assert.equal(posts,0);
});
