import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {readSiteCreateRequest,encodeSiteCreateRequest,dispatchSiteCreate,siteCreatePending} from '../web/src/siteCreateRequest.ts';
function setup(php=false){
 const payload={name:'我的网站',slug:'my-site',domain:'www.example.test',php_version_id:php?'php-8.5.10':''};
 if(php)payload.php_settings={memory_mb:128,max_execution_seconds:60,upload_mb:2,post_mb:8,timezone:'UTC',display_errors:false,max_children:3,max_requests:500,process_manager:'ondemand'};
 const value={format:1,actor:'admin',key:randomUUID(),payload,state:'prepared',job:'',closed:false},saved=[],calls=[],jobs=new Map();let active=true,lose=true,fail=-1;
 const io={active:()=>active,save(v){if(saved.length===fail)throw Error('storage unavailable');saved.push(encodeSiteCreateRequest(v,'admin'));},async post(body,key){calls.push({body:structuredClone(body),key});let receipt=jobs.get(key);if(!receipt){receipt={job_id:'a'.repeat(32)};jobs.set(key,receipt);}if(lose){lose=false;throw TypeError('accepted then disconnected');}return receipt;}};
 return {value,saved,calls,jobs,io,stop(){active=false},noLoss(){lose=false},failSave(index){fail=index}};
}
for(const php of [false,true])test(`${php?'PHP':'static'}: lost reply and reload preserve body/key; explicit continuation resolves one original job`,async()=>{
 const h=setup(php);await assert.rejects(dispatchSiteCreate(h.value,h.io),/disconnected/);
 assert.equal(h.value.state,'unknown');assert.ok(siteCreatePending(h.value));assert.equal(h.calls.length,1);
 const raw=h.saved.at(-1),original=readSiteCreateRequest(raw,'admin');assert.equal(encodeSiteCreateRequest(original,'admin'),raw);assert.equal(h.calls.length,1);
 assert.equal(await dispatchSiteCreate(original,h.io),'a'.repeat(32));assert.equal(h.calls.length,2);assert.deepEqual(h.calls[1],h.calls[0]);assert.equal(h.jobs.size,1);assert.equal(original.state,'registered');
 assert.equal(await dispatchSiteCreate(original,h.io),'a'.repeat(32));assert.equal(h.calls.length,2);assert.ok(!siteCreatePending(original));
});
test('failed initial storage never sends; failed receipt storage retains the prepared request',async()=>{
 const h=setup();h.failSave(0);await assert.rejects(dispatchSiteCreate(h.value,h.io),/storage/);assert.equal(h.calls.length,0);
 const ack=setup(true);ack.noLoss();ack.failSave(1);await assert.rejects(dispatchSiteCreate(ack.value,ack.io),/storage/);assert.equal(ack.saved.length,1);const record=readSiteCreateRequest(ack.saved[0],'admin');assert.equal(record.state,'prepared');ack.failSave(-1);await dispatchSiteCreate(record,ack.io);assert.equal(ack.jobs.size,1);assert.deepEqual(ack.calls[0],ack.calls[1]);
});
test('disposed account context cannot send after save or persist a late acknowledgement',async()=>{
 const h=setup();h.io.save=v=>{h.saved.push(JSON.stringify(v));h.stop()};await dispatchSiteCreate(h.value,h.io);assert.equal(h.calls.length,0);
 const late=setup();late.io.post=async()=>{late.stop();return {job_id:'a'.repeat(32)}};await dispatchSiteCreate(late.value,late.io);assert.equal(late.saved.length,1);assert.equal(JSON.parse(late.saved[0]).state,'prepared');
});
test('payload change during pending response never overwrites the original intent',async()=>{
 const h=setup(true),original=structuredClone(h.value.payload);h.io.post=async body=>{assert.notEqual(body,h.value.payload);h.value.payload.php_settings.process_manager='dynamic';return {job_id:'a'.repeat(32)}};
 await assert.rejects(dispatchSiteCreate(h.value,h.io),/身份变化/);assert.equal(h.saved.length,1);assert.deepEqual(JSON.parse(h.saved[0]).payload,original);
});
test('identity mutation by save is rejected before sending',async()=>{const h=setup();h.io.save=v=>{h.saved.push(JSON.stringify(v));h.value.actor='other'};await assert.rejects(dispatchSiteCreate(h.value,h.io),/保存期间/);assert.equal(h.calls.length,0)});
test('closed record and invalid response never become a new task',async()=>{
 const closed=setup();closed.value.closed=true;await assert.rejects(dispatchSiteCreate(closed.value,closed.io),/结束/);assert.equal(closed.calls.length+closed.saved.length,0);
 const h=setup();h.io.post=async()=>({job_id:'not-a-job'});await assert.rejects(dispatchSiteCreate(h.value,h.io),/回执/);assert.equal(h.value.state,'unknown');assert.equal(h.value.job,'');
});
test('all HTTP failure kinds keep the same original request without automatic retry',async()=>{
 for(const message of ['401 session ended','409 conflict','503 unavailable','network disconnected']){
  const h=setup();let count=0;h.io.post=async()=>{count++;throw Error(message)};await assert.rejects(dispatchSiteCreate(h.value,h.io));assert.equal(count,1);assert.equal(h.value.state,'unknown');assert.equal(JSON.parse(h.saved.at(-1)).key,h.value.key);
 }
});
test('malformed, cross-account and expanded payloads are rejected without replacement',()=>{
 const original=setup(true).value;
 const changes=[v=>v.actor='other',v=>v.payload.php_version_id='php-8.4.25',v=>v.payload.php_settings.max_children=99,v=>v.payload.extra='secret',v=>v.extra=true,v=>v.payload.name='',v=>v.payload.slug='../etc',v=>v.payload.domain='https://bad domain',v=>v.job='a'.repeat(32),v=>v.state='succeeded',v=>v.format=true];
 // A different valid release is a valid fresh record, so bind it through the
 // immutable dispatch identity test rather than guessing another original body.
 changes.splice(1,1);
 for(const change of changes){const v=structuredClone(original);change(v);assert.throws(()=>readSiteCreateRequest(JSON.stringify(v),'admin'));}
 assert.throws(()=>readSiteCreateRequest('{','admin'));assert.throws(()=>readSiteCreateRequest(' '.repeat(8193),'admin'));
});
