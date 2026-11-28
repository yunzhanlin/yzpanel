import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {createRequire} from 'node:module';
const {reactive}=createRequire(new URL('../web/package.json',import.meta.url))('vue');
import {readDatabaseCreateRequest,encodeDatabaseCreateRequest,databaseCreatePending,dispatchDatabaseCreate} from '../web/src/databaseCreateRequest.ts';
function fixture(kind='instance',version='8.4.11'){
 const payload=kind==='instance'?{kind,name:'业务实例',release_id:'mysql-'+version,port:13308}:{kind,name:'app_data',server_id:'b'.repeat(32)};
 const record={format:1,actor:'admin',key:randomUUID(),payload,state:'prepared',job:'',closed:false};
 const saves=[],calls=[],jobs=new Map();let active=true,loss=true,fail=-1;
 const io={active:()=>active,save(v){if(saves.length===fail)throw Error('storage unavailable');saves.push(encodeDatabaseCreateRequest(v,'admin'));},async post(path,body,key){calls.push({path,body:structuredClone(body),key});let job=jobs.get(key);if(!job){job={job_id:'a'.repeat(32)};jobs.set(key,job)}if(loss){loss=false;throw Error('registered then reply lost')}return job}};
 return {record,saves,calls,jobs,io,noLoss(){loss=false},stop(){active=false},failSave(n){fail=n}};
}
for(const [kind,version] of [['instance','8.0.46'],['instance','8.4.11'],['database','8.4.11']])test(`${kind} ${version}: reload is read-only; explicit continuation retains path/body/key and one original job`,async()=>{
 const h=fixture(kind,version);await assert.rejects(dispatchDatabaseCreate(h.record,h.io),/reply lost/);assert.equal(h.calls.length,1);assert.ok(databaseCreatePending(h.record));
 const raw=h.saves.at(-1),old=readDatabaseCreateRequest(raw,'admin');assert.equal(encodeDatabaseCreateRequest(old,'admin'),raw);assert.equal(h.calls.length,1);
 assert.equal(await dispatchDatabaseCreate(old,h.io),'a'.repeat(32));assert.deepEqual(h.calls[0],h.calls[1]);assert.equal(h.jobs.size,1);assert.equal(old.state,'registered');assert.ok(!databaseCreatePending(old));
 assert.equal(await dispatchDatabaseCreate(old,h.io),'a'.repeat(32));assert.equal(h.calls.length,2);
 const first=h.calls[0];assert.equal(first.path,kind==='instance'?'/databases/instances':`/databases/instances/${'b'.repeat(32)}/databases`);
 assert.deepEqual(first.body,kind==='instance'?{name:'业务实例',release_id:'mysql-'+version,port:13308}:{name:'app_data'});
});
test('failed initial storage blocks POST; failed ACK storage keeps original prepared key',async()=>{
 const h=fixture();h.failSave(0);await assert.rejects(dispatchDatabaseCreate(h.record,h.io),/storage/);assert.equal(h.calls.length,0);
 const ack=fixture('database');ack.noLoss();ack.failSave(1);await assert.rejects(dispatchDatabaseCreate(ack.record,ack.io),/storage/);const original=readDatabaseCreateRequest(ack.saves[0],'admin');assert.equal(original.state,'prepared');ack.failSave(-1);await dispatchDatabaseCreate(original,ack.io);assert.equal(ack.jobs.size,1);assert.deepEqual(ack.calls[0],ack.calls[1]);
});
test('account disposal before POST or during a late reply does not persist new state',async()=>{
 const a=fixture();a.io.save=v=>{a.saves.push(JSON.stringify(v));a.stop()};await dispatchDatabaseCreate(a.record,a.io);assert.equal(a.calls.length,0);
 const b=fixture();b.io.post=async()=>{b.stop();return {job_id:'a'.repeat(32)}};await dispatchDatabaseCreate(b.record,b.io);assert.equal(b.saves.length,1);assert.equal(JSON.parse(b.saves[0]).state,'prepared');
});
test('changed version/port/instance while saving or waiting cannot overwrite original identity',async()=>{
 for(const change of [v=>v.payload.release_id='mysql-8.0.46',v=>v.payload.port=13309,v=>v.actor='other']){
  const h=fixture();h.io.save=v=>{h.saves.push(JSON.stringify(v));change(h.record)};await assert.rejects(dispatchDatabaseCreate(h.record,h.io),/保存期间/);assert.equal(h.calls.length,0);
 }
 const h=fixture('database'),original=structuredClone(h.record.payload);h.io.post=async()=>{h.record.payload.server_id='c'.repeat(32);return {job_id:'a'.repeat(32)}};await assert.rejects(dispatchDatabaseCreate(h.record,h.io),/身份变化/);assert.equal(h.saves.length,1);assert.deepEqual(JSON.parse(h.saves[0]).payload,original);
});
test('closed or invalid receipt never becomes fresh work; all HTTP errors remain unknown without retry',async()=>{
 const h=fixture();h.record.closed=true;await assert.rejects(dispatchDatabaseCreate(h.record,h.io),/结束/);assert.equal(h.calls.length+h.saves.length,0);
 for(const reply of [null,{}, {job_id:'invalid'}]){const f=fixture();f.io.post=async()=>reply;await assert.rejects(dispatchDatabaseCreate(f.record,f.io),/回执/);assert.equal(f.record.state,'unknown');assert.equal(f.record.job,'')}
 for(const message of ['401','409','503','connection closed']){const f=fixture();let count=0;f.io.post=async()=>{count++;throw Error(message)};await assert.rejects(dispatchDatabaseCreate(f.record,f.io));assert.equal(count,1);assert.equal(f.record.key,JSON.parse(f.saves.at(-1)).key)}
});
test('invalid and cross-account records refuse replacement, paths and extra credential fields',()=>{
 const changes=[v=>v.actor='other',v=>v.format=true,v=>v.extra='x',v=>v.payload.port=13305,v=>v.payload.port=13306.5,v=>v.payload.release_id='mysql-8.4.11/evil',v=>v.payload.name='  trimmed  ',v=>v.payload.password='secret',v=>v.job='a'.repeat(32),v=>v.state='done'];
 for(const mutate of changes){const v=fixture().record;mutate(v);assert.throws(()=>readDatabaseCreateRequest(JSON.stringify(v),'admin'))}
 for(const mutate of [v=>v.payload.server_id='../etc',v=>v.payload.name='UPPER',v=>v.payload.kind='backup']){const v=fixture('database').record;mutate(v);assert.throws(()=>readDatabaseCreateRequest(JSON.stringify(v),'admin'))}
 assert.throws(()=>readDatabaseCreateRequest('{','admin'));assert.throws(()=>readDatabaseCreateRequest(' '.repeat(8193),'admin'));
});

test('Vue reactive request is cloned into a plain immutable body before dispatch',async()=>{
 const h=fixture(),record=reactive(h.record);let sent;h.io.post=async(path,body,key)=>{sent={path,body,key};assert.notEqual(body,record.payload);return {job_id:'a'.repeat(32)}};
 await dispatchDatabaseCreate(record,h.io);assert.equal(record.state,'registered');assert.deepEqual(sent.body,{name:'业务实例',release_id:'mysql-8.4.11',port:13308});assert.equal(sent.key,record.key);
});
