import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {createRequire} from 'node:module';
import {readScheduleRunRequest,encodeScheduleRunRequest,scheduleRunPending,checkedOriginalScheduleRun,dispatchScheduleRun} from '../web/src/scheduleRunRequest.ts';
const {reactive}=createRequire(new URL('../web/package.json',import.meta.url))('vue');
function fixture(){
 const payload={schedule_id:'b'.repeat(32),expected_revision:3,name:'每日网站备份',kind:'site_backup',target_summary:'网站备份 · example.test · 目标 '+ 'c'.repeat(32)};
 const record={format:1,actor:'admin',key:randomUUID(),payload,state:'prepared',run:'',closed:false};
 const reply={id:'a'.repeat(32),schedule_id:payload.schedule_id,schedule_name:payload.name,trigger:'manual',state:'queued',scheduled_for:1795737600};
 const saves=[],calls=[],runs=new Map();let active=true,lose=true,fail=-1,revision=3,deleted=false;
 const io={active:()=>active,save(v){if(saves.length===fail)throw Error('storage unavailable');saves.push(encodeScheduleRunRequest(v,'admin'));},async post(path,body,key){calls.push({path,body:structuredClone(body),key});let v=runs.get(key);if(!v){if(deleted||body.expected_revision!==revision)throw Error('409 plan changed or deleted');v=structuredClone(reply);runs.set(key,v);}if(lose){lose=false;throw Error('accepted then response lost')}return structuredClone(v);}};
 return {record,reply,saves,calls,runs,io,stop(){active=false},noLoss(){lose=false},failSave(i){fail=i},edit(){revision++},remove(){deleted=true}};
}
test('lost reply, reload and explicit continuation keep one original run after plan edit/deletion',async()=>{
 const h=fixture();await assert.rejects(dispatchScheduleRun(h.record,h.io),/response lost/);assert.ok(scheduleRunPending(h.record));assert.equal(h.calls.length,1);
 const old=readScheduleRunRequest(h.saves.at(-1),'admin');assert.equal(h.calls.length,1);h.edit();h.remove();h.runs.get(old.key).state='failed';
 assert.equal(await dispatchScheduleRun(old,h.io),h.reply.id);assert.equal(h.runs.size,1);assert.deepEqual(h.calls[0],h.calls[1]);assert.deepEqual(h.calls[1].body,{expected_revision:3});assert.equal(old.state,'registered');
 await dispatchScheduleRun(old,h.io);assert.equal(h.calls.length,2);assert.equal(checkedOriginalScheduleRun(h.runs.get(old.key),old.payload,old.run).state,'failed');
});
test('stale fresh intent or deleted plan never creates a run or changes its revision',async()=>{
 for(const drift of ['edit','remove']){const h=fixture();h.noLoss();h[drift]();await assert.rejects(dispatchScheduleRun(h.record,h.io),/409/);assert.equal(h.runs.size,0);assert.equal(h.record.payload.expected_revision,3);assert.equal(h.record.state,'unknown');assert.equal(h.calls.length,1);}
});
test('initial save failure blocks POST, lost ACK persistence preserves recoverable original',async()=>{
 const h=fixture();h.failSave(0);await assert.rejects(dispatchScheduleRun(h.record,h.io),/storage/);assert.equal(h.calls.length,0);
 const ack=fixture();ack.noLoss();ack.failSave(1);await assert.rejects(dispatchScheduleRun(ack.record,ack.io),/storage/);const old=readScheduleRunRequest(ack.saves[0],'admin');ack.failSave(-1);await dispatchScheduleRun(old,ack.io);assert.equal(ack.runs.size,1);assert.deepEqual(ack.calls[0],ack.calls[1]);
});
test('reactive record sends only a plain revision body, never script content or display summary',async()=>{
 const h=fixture(),value=reactive(h.record);h.io.post=async(path,body,key)=>{assert.equal(path,`/schedules/${value.payload.schedule_id}/run`);assert.deepEqual(body,{expected_revision:3});assert.equal(key,value.key);assert.ok(Object.getPrototypeOf(body)===Object.prototype);return h.reply;};await dispatchScheduleRun(value,h.io);assert.equal(value.state,'registered');
});
test('session disposal before POST or after late reply performs no later write',async()=>{
 const h=fixture();h.io.save=v=>{h.saves.push(JSON.stringify(v));h.stop()};await dispatchScheduleRun(h.record,h.io);assert.equal(h.calls.length,0);
 for(const rejects of [false,true]){const late=fixture();late.io.post=async()=>{late.stop();if(rejects)throw Error('late failure');return late.reply};await dispatchScheduleRun(late.record,late.io);assert.equal(late.saves.length,1);assert.equal(late.record.run,'');}
});
test('identity changes during save or dispatch do not attach an unrelated receipt',async()=>{
 for(const mutate of [v=>v.payload.expected_revision++,v=>v.payload.schedule_id='d'.repeat(32),v=>v.payload.name='另一任务',v=>v.key=randomUUID(),v=>v.closed=true]){
  const h=fixture();h.io.save=v=>{h.saves.push(JSON.stringify(v));mutate(h.record)};await assert.rejects(dispatchScheduleRun(h.record,h.io),/保存期间/);assert.equal(h.calls.length,0);
  const late=fixture();late.io.post=async()=>{mutate(late.record);return late.reply};await assert.rejects(dispatchScheduleRun(late.record,late.io),/身份变化/);assert.equal(late.saves.length,1);
 }
});
test('ACK must be exact original manual run, including scope, state and optional job',async()=>{
 for(const change of [v=>v.schedule_id='d'.repeat(32),v=>v.schedule_name='后来改名',v=>v.trigger='scheduled',v=>v.id='not-an-id',v=>v.state='unknown',v=>v.scheduled_for=-1,v=>v.job_id='../task']){
  const h=fixture(),reply=structuredClone(h.reply);change(reply);h.io.post=async()=>reply;await assert.rejects(dispatchScheduleRun(h.record,h.io));assert.equal(h.record.state,'unknown');assert.equal(h.record.run,'');assert.ok(scheduleRunPending(h.record));
 }
});
test('registered progress failures remain readonly and cannot erase original registration',async()=>{
 const h=fixture();h.noLoss();await dispatchScheduleRun(h.record,h.io);const original=encodeScheduleRunRequest(h.record,'admin');
 assert.throws(()=>checkedOriginalScheduleRun({...h.reply,id:'d'.repeat(32)},h.record.payload,h.record.run));
 assert.equal(encodeScheduleRunRequest(h.record,'admin'),original);await dispatchScheduleRun(h.record,h.io);assert.equal(h.calls.length,1);
 assert.equal(checkedOriginalScheduleRun({...h.reply,state:'failed',error:'actual failure'},h.record.payload,h.record.run).state,'failed');
});
test('HTTP errors preserve original request with zero automatic resubmissions',async()=>{
 for(const message of ['401','409 active run','404','503']){const h=fixture();let n=0;h.io.post=async()=>{n++;throw Error(message)};await assert.rejects(dispatchScheduleRun(h.record,h.io));assert.equal(n,1);assert.equal(h.record.state,'unknown');assert.equal(JSON.parse(h.saves.at(-1)).key,h.record.key);}
});
test('local close sends no cancellation and preserves original key and intent',async()=>{
 const h=fixture();h.record.closed=true;await assert.rejects(dispatchScheduleRun(h.record,h.io),/结束/);assert.equal(h.calls.length+h.saves.length,0);assert.ok(!scheduleRunPending(h.record));assert.equal(readScheduleRunRequest(encodeScheduleRunRequest(h.record,'admin'),'admin').key,h.record.key);
});
test('expanded, corrupt, cross-actor and unsafe revision records cannot replace original',()=>{
 for(const change of [v=>v.actor='other',v=>v.format=true,v=>v.payload.expected_revision=0,v=>v.payload.expected_revision=Number.MAX_SAFE_INTEGER+1,v=>v.payload.expected_revision='3',v=>v.payload.schedule_id='../etc',v=>v.payload.name=' x ',v=>v.payload.name='文'.repeat(61),v=>v.payload.kind='unknown',v=>v.payload.script='secret',v=>v.payload.target_summary='',v=>v.payload.target_summary='x'.repeat(2049),v=>v.run='a'.repeat(32),v=>v.password='secret']){const h=fixture();change(h.record);assert.throws(()=>readScheduleRunRequest(JSON.stringify(h.record),'admin'));}
 assert.throws(()=>readScheduleRunRequest('{','admin'));assert.throws(()=>readScheduleRunRequest(' '.repeat(16385),'admin'));
 const h=fixture();h.record.payload.name='😀'.repeat(60);assert.equal(readScheduleRunRequest(encodeScheduleRunRequest(h.record,'admin'),'admin').payload.name,h.record.payload.name);
});
