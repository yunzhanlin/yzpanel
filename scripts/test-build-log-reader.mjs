import test from 'node:test';
import assert from 'node:assert/strict';
import { createBuildLogReader, readBuildAttempts } from '../web/src/buildLogReader.ts';

const A='a'.repeat(32), B='b'.repeat(32), J='1'.repeat(32), K='2'.repeat(32);
const row=(attempt=A,current=true,state='running',record_state=state)=>({attempt_id:attempt,current,state,record_state,error:'',record_sha256:'f'.repeat(64),steps:[{time:'2026-10-27T03:46:54Z',message:'original compiler'}]});
const target=(id=J)=>({id,kind:'install_runtime',title:'PHP 8.2.35'});
const log=(content)=>({content,path:'/private/actual-build.log'});
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};};

test('always reads the selected exact attempt; successful no-op and legacy have distinct logs',async()=>{
 const calls=[];const r=createBuildLogReader(async p=>{calls.push(p);return p.endsWith('/attempts')?[row(A,true,'succeeded'),row('',false,'failed')]:log(p.includes('legacy')?'original legacy failure':'Verified existing runtime; no new compiler');},()=>{});
 await r.open(target());assert.equal(r.state.content,'Verified existing runtime; no new compiler');assert.equal(r.state.selected,A);
 await r.select('legacy');assert.equal(r.state.content,'original legacy failure');
 assert.deepEqual(calls,[`/jobs/${J}/attempts`,`/jobs/${J}/log?attempt=${A}`,`/jobs/${J}/log?attempt=legacy`]);
 assert.ok(calls.every(p=>!p.endsWith('/retry')&&!p.endsWith('/install')));
});

test('slow old job history cannot overwrite another job or request its log',async()=>{
 const old=deferred(),calls=[];const r=createBuildLogReader(async p=>{calls.push(p);if(p===`/jobs/${J}/attempts`)return old.promise;return p.endsWith('/attempts')?[row(B)]:log('new job only');},()=>{});
 const pending=r.open(target());await r.open(target(K));old.resolve([row(A)]);await pending;
 assert.equal(r.state.target.id,K);assert.equal(r.state.selected,B);assert.equal(r.state.content,'new job only');assert.ok(!calls.includes(`/jobs/${J}/log?attempt=${A}`));
});

test('slow old log and its error cannot overwrite the newly selected history',async()=>{
 for(const fails of [false,true]){
  const old=deferred();const r=createBuildLogReader(async p=>p.endsWith('/attempts')?[row(A),row(B,false,'failed')]:p.endsWith(A)?old.promise:log('B original failure'),()=>{});
  const opening=r.open(target());await Promise.resolve();await Promise.resolve();await r.select(B);
  if(fails)old.reject(new Error('stale A error'));else old.resolve(log('stale A result'));
  await opening;assert.equal(r.state.selected,B);assert.equal(r.state.content,'B original failure');assert.equal(r.state.logError,'');assert.equal(r.state.logLoading,false);
 }
});

test('close invalidates both an in-flight history and an in-flight log',async()=>{
 for(const phase of ['history','log']){
  const d=deferred();const r=createBuildLogReader(async p=>p.endsWith('/attempts')?(phase==='history'?d.promise:[row(A)]):d.promise,()=>{});
  const opening=r.open(target());await Promise.resolve();await Promise.resolve();r.close();d.resolve(phase==='history'?[row(A)]:log('secret old log'));await opening;
  assert.equal(r.state.target,null);assert.equal(r.state.content,'');assert.deepEqual(r.state.attempts,[]);assert.equal(r.state.logLoading,false);
 }
});

test('refresh preserves an explicit historical selection when a new current attempt appears',async()=>{
 let count=0;const r=createBuildLogReader(async p=>p.endsWith('/attempts')?(count++?[row(B),row(A,false,'failed')]:[row(A)]):log(p),()=>{});
 await r.open(target());await r.refresh();assert.equal(r.state.selected,A);assert.equal(r.state.attempts.find(x=>x.attempt_id===A).current,false);assert.equal(r.state.content,`/jobs/${J}/log?attempt=${A}`);
 await r.select(B);assert.equal(r.state.content,`/jobs/${J}/log?attempt=${B}`);
});

test('newer refresh wins even if an older refresh returns later',async()=>{
 const slow=deferred();let reads=0;const r=createBuildLogReader(async p=>p.endsWith('/attempts')?(++reads===2?slow.promise:[row(reads===1?A:B)]):log(p),()=>{});
 await r.open(target());const stale=r.refresh();await r.refresh();slow.resolve([row(A)]);await stale;
 assert.equal(r.state.selected,B);assert.equal(r.state.content,`/jobs/${J}/log?attempt=${B}`);assert.equal(r.state.historyLoading,false);
});

test('failed or malformed history clears old content rather than borrowing a prior success',async()=>{
 for(const response of [new Error('original ledger is unavailable'),[],null,[row(A),row(A,false)]]){
  let calls=0;const r=createBuildLogReader(async p=>{if(!p.endsWith('/attempts'))return log('old success');if(calls++===0)return [row(A)];if(response instanceof Error)throw response;return response;},()=>{});
  await r.open(target());await r.refresh();assert.equal(r.state.content,'');assert.equal(r.state.readAt,0);assert.deepEqual(r.state.attempts,[]);assert.ok(r.state.historyError);
 }
});

test('failed log clears the previous content and leaves the selected original failure visible',async()=>{
 const r=createBuildLogReader(async p=>{if(p.endsWith('/attempts'))return [row(A),{...row(B,false,'failed'),error:'actual out of memory'}];if(p.endsWith(B))throw new Error('original log unavailable');return log('current log');},()=>{});
 await r.open(target());const request=r.select(B);assert.equal(r.state.content,'');await request;
 assert.equal(r.state.selected,B);assert.equal(r.state.attempts[1].error,'actual out of memory');assert.equal(r.state.logError,'original log unavailable');assert.equal(r.state.readAt,0);
});

test('unknown targets and attempts never make network requests',async()=>{
 const calls=[];const r=createBuildLogReader(async p=>{calls.push(p);return p.endsWith('/attempts')?[row(A)]:log('actual');},()=>{});
 await r.open({...target(),id:'../bad'});await r.open({...target(),kind:'software_install'});assert.deepEqual(calls,[]);
 await r.open(target());await r.select('../other');await r.select(B);assert.equal(calls.length,2);
});

test('history parser rejects ambiguous identity/current flags and preserves raw uncertainty',()=>{
 const uncertain=row(A,true,'needs_attention','running');uncertain.error='No completion receipt';
 assert.equal(readBuildAttempts([uncertain])[0].record_state,'running');
 for(const value of [[row(A,false)],[row(A),row(B,true)],[{...row(A),attempt_id:'legacy'}],[{...row(A),state:'__proto__'}],[{...row(A),state:['failed']}],[{...row(A),state:null}],[{...row(A),record_state:'succeeded-ish'}],[{...row(A),record_sha256:'x'}],[{...row(A),steps:[{time:'t',message:null}]}],Array.from({length:65},()=>row())])assert.throws(()=>readBuildAttempts(value));
 const original=row();const parsed=readBuildAttempts([original]);original.steps[0].message='mutated outside';assert.equal(parsed[0].steps[0].message,'original compiler');
});
