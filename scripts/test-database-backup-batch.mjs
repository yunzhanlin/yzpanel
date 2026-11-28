import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {newBackupBatch,parseBackupBatch,backupBatchUnfinished,dispatchBackupBatch} from '../web/src/databaseBackupBatch.ts';

const targets=Array.from({length:3},(_,i)=>({id:String(i+1).repeat(32),server_id:'a'.repeat(32),name:`app_${i+1}`,revision:1}));
function setup(){
 const batch=newBackupBatch('admin',targets,randomUUID),saved=[],calls=[],jobs=new Map();let wireLoss=-1,storageFailure=-1,active=true,eligible=targets;
 const io={save(value){if(saved.length===storageFailure)throw new Error('storage full');saved.push(JSON.stringify(value));},eligible:()=>eligible,active:()=>active,changed(){},async request(target,key){calls.push({target:{...target},key});let job=jobs.get(key);if(!job){job=(jobs.size+10).toString(16).padStart(32,'0');jobs.set(key,job);}if(calls.length===wireLoss)throw new TypeError('reply lost after fixture accepted');return {job_id:job};}};
 return {batch,saved,calls,jobs,io,lose(n){wireLoss=n;},failSave(n){storageFailure=n;},stop(){active=false;},setEligible(v){eligible=v;}};
}
test('partial success stops once, preserves original keys, and explicit reentry skips registered items',async()=>{
 const h=setup();h.lose(2);const keys=h.batch.items.map(i=>i.request_key);await dispatchBackupBatch(h.batch,h.io);
 assert.deepEqual(h.batch.items.map(i=>i.state),['registered','unknown','pending']);assert.equal(h.calls.length,2);assert.equal(h.jobs.size,2);
 const recovered=parseBackupBatch(h.saved.at(-1),'admin');assert.deepEqual(recovered.items.map(i=>i.request_key),keys);
 h.lose(-1);await dispatchBackupBatch(recovered,h.io);
 assert.deepEqual(h.calls.map(c=>c.key),[keys[0],keys[1],keys[1],keys[2]]);assert.equal(h.jobs.size,3);assert.equal(backupBatchUnfinished(recovered),false);
});
test('reading a submitting journal does not create work or rewrite its bytes',()=>{
 const h=setup();h.batch.items[0].state='submitting';const raw=JSON.stringify(h.batch);const read=parseBackupBatch(raw,'admin');assert.equal(JSON.stringify(read),raw);assert.equal(h.calls.length,0);assert(backupBatchUnfinished(read));
});
test('no POST is sent when initial progress cannot be persisted',async()=>{
 const h=setup();h.failSave(0);await assert.rejects(dispatchBackupBatch(h.batch,h.io),/storage/);assert.equal(h.calls.length,0);
});
test('lost persistence after a valid receipt leaves original submitting record usable for same-key explicit resolution',async()=>{
 const h=setup();h.failSave(1);await assert.rejects(dispatchBackupBatch(h.batch,h.io),/storage/);assert.equal(h.calls.length,1);const originalKey=h.calls[0].key;
 const recovered=parseBackupBatch(h.saved.at(-1),'admin');assert.equal(recovered.items[0].state,'submitting');h.failSave(-1);await dispatchBackupBatch(recovered,h.io);assert.equal(h.calls[1].key,originalKey);assert.equal(h.jobs.size,3);
});
test('a later database revision change blocks only subsequent dispatch and retains original metadata',async()=>{
 const h=setup(),send=h.io.request;h.io.request=async(...args)=>{const reply=await send(...args);h.setEligible(targets.map((v,i)=>i===1?{...v,revision:2}:v));return reply;};
 await dispatchBackupBatch(h.batch,h.io);assert.equal(h.calls.length,1);assert.deepEqual(h.batch.items.map(i=>i.state),['registered','blocked','pending']);assert.equal(h.batch.items[1].target.revision,1);
});
test('missing fresh inventory never dispatches selected stale databases',async()=>{
 const h=setup();h.setEligible([]);await dispatchBackupBatch(h.batch,h.io);assert.equal(h.calls.length,0);assert.equal(h.batch.items[0].state,'blocked');
});
test('disposal after an accepted response persists its original receipt but sends no next item',async()=>{
 const h=setup(),send=h.io.request;h.io.request=async(...args)=>{const reply=await send(...args);h.stop();return reply;};await dispatchBackupBatch(h.batch,h.io);assert.equal(h.calls.length,1);assert.equal(h.batch.items[0].state,'registered');
});
test('malformed response pauses without dispatching the remaining items',async()=>{
 const h=setup();h.io.request=async(target,key)=>{h.calls.push({target,key});return {job_id:'foreign-format'};};await dispatchBackupBatch(h.batch,h.io);assert.equal(h.calls.length,1);assert.equal(h.batch.items[0].state,'unknown');assert.equal(h.batch.items[0].job_id,'');
});
test('local records reject other actors, changed formats, repeated keys/targets and invented registered job ids',async t=>{
 for(const kind of ['actor','format','key','target','job','size'])await t.test(kind,()=>{const h=setup(),b=structuredClone(h.batch);if(kind==='actor')b.actor='other';if(kind==='format')b.format=9;if(kind==='key')b.items[1].request_key=b.items[0].request_key;if(kind==='target')b.items[1].target.id=b.items[0].target.id;if(kind==='job'){b.items[0].state='registered';b.items[0].job_id='';}if(kind==='size')b.items=Array(101).fill(b.items[0]);assert.throws(()=>parseBackupBatch(JSON.stringify(b),'admin'));});
});
test('closed batch is never dispatched and registered failures are not retried as backup work',async()=>{
 const h=setup();h.batch.closed=true;await assert.rejects(dispatchBackupBatch(h.batch,h.io),/结束/);assert.equal(h.calls.length,0);
});
test('request closure receives immutable original target and key',async()=>{
 const h=setup(),send=h.io.request;h.io.request=async(target,key)=>{assert(Object.isFrozen(target));return send(target,key);};await dispatchBackupBatch(h.batch,h.io);assert.equal(h.jobs.size,3);
});
