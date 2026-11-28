import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {dispatchRegistrySecurityRequest,readRegistrySecurityRequests,encodeRegistrySecurityRequests,registrySecurityPending} from '../web/src/registrySecurityRequest.ts';
const create=(overrides={})=>({format:1,key:randomUUID(),actor:'owner',appID:'system-hardening',target:'system-hardening',name:'系统加固',action:'install',body:{expected_version:'1.1.0',expected_sha256:'a'.repeat(64),settings:{profile:'baseline'}},state:'prepared',job:'',error:'',closed:false,...overrides});
const decode=(value,actor='owner')=>readRegistrySecurityRequests(JSON.stringify({format:1,actor,requests:value}),actor);
test('three reviewed targets preserve exact package, policy and original keys across serialization',()=>{
 const values=[create(),create({appID:'anti-intrusion',target:'intrusion-prevention',body:{expected_version:'1.1.0',expected_sha256:'b'.repeat(64),settings:{max_retry:5,find_time_minutes:10,ban_time_minutes:60}}}),create({appID:'nginx-waf',target:'nginx-waf',action:'update',body:{expected_version:'2.6.0',expected_sha256:'c'.repeat(64),review_package:true}})];assert.deepEqual(readRegistrySecurityRequests(encodeRegistrySecurityRequests(values,'owner'),'owner'),values);
});
test('other actors, target aliases, duplicate ownership, invalid jobs and unexpected credential fields are rejected',async t=>{
 const cases={actor:v=>v.actor='other',target:v=>v.appID='anti-intrusion',key:v=>v.key='not-a-key',format:v=>v.format=2,version:v=>v.body.expected_version='latest',digest:v=>v.body.expected_sha256='A'.repeat(64),credential:v=>v.body.settings.password='secret',NaN:v=>v.body.settings.profile=NaN,extra:v=>v.body.unreviewed=true,job:v=>v.job='b'.repeat(32),registered:v=>v.state='registered',review:v=>v.body.review_package=true};
 for(const [name,alter] of Object.entries(cases))await t.test(name,()=>{const v=create();alter(v);assert.throws(()=>encodeRegistrySecurityRequests([v],'owner'));});
 assert.throws(()=>decode([create(),create()]));assert.throws(()=>readRegistrySecurityRequests(encodeRegistrySecurityRequests([create()],'owner'),'other'));assert.throws(()=>readRegistrySecurityRequests('x'.repeat(513*1024),'owner'));
});
test('persistence failure prevents the first POST',async()=>{let posts=0;await assert.rejects(dispatchRegistrySecurityRequest(create(),{active:()=>true,save:()=>{throw Error('quota');},post:async()=>{posts++;}}),/quota/);assert.equal(posts,0);});
test('owner changed during save or an in-flight reply cannot dispatch or persist under the new owner',async()=>{
 let active=true,posts=0;await dispatchRegistrySecurityRequest(create(),{active:()=>active,save:()=>{active=false;},post:async()=>{posts++;}});assert.equal(posts,0);
 active=true;let writes=0,release;const v=create();const pending=dispatchRegistrySecurityRequest(v,{active:()=>active,save:()=>writes++,post:()=>new Promise(resolve=>{release=resolve;})});assert.equal(writes,1);active=false;release({job_id:'b'.repeat(32)});await pending;assert.equal(writes,1);assert.equal(v.state,'prepared');assert.equal(v.job,'');
});
test('lost accepted reply reloads without POST; explicit original continuation returns one job even when package selection changed elsewhere',async()=>{
 let raw='',calls=[],registered=new Map();const first=create();const post=async(path,body,key)=>{calls.push({path,body:structuredClone(body),key});let job=registered.get(key);if(!job){job='c'.repeat(32);registered.set(key,job);throw Error('accepted then disconnected');}return {job_id:job};};
 await assert.rejects(dispatchRegistrySecurityRequest(first,{active:()=>true,save:()=>{raw=encodeRegistrySecurityRequests([first],'owner');},post}),/disconnected/);const original=raw;assert.equal(first.state,'unknown');assert.equal(calls.length,1);
 const reloaded=readRegistrySecurityRequests(raw,'owner')[0];assert.equal(raw,original);assert.equal(calls.length,1);const unrelated=create({body:{expected_version:'9.9.9',expected_sha256:'d'.repeat(64),settings:{profile:'strict'}}});assert.notEqual(unrelated.key,reloaded.key);
 await dispatchRegistrySecurityRequest(reloaded,{active:()=>true,save:()=>{raw=encodeRegistrySecurityRequests([reloaded],'owner');},post});assert.equal(registered.size,1);assert.equal(calls.length,2);assert.deepEqual(calls[0],calls[1]);assert.equal(reloaded.job,'c'.repeat(32));assert.equal(reloaded.state,'registered');
 await dispatchRegistrySecurityRequest(reloaded,{active:()=>true,save:()=>{throw Error('registered must not save');},post});assert.equal(calls.length,2);
});
test('HTTP rejection and malformed acknowledgement retain the exact original request until explicit closure',async()=>{
 for(const error of [Object.assign(Error('HTTP409'),{status:409}),Object.assign(Error('HTTP400'),{status:400}),null]){
  const v=create(),key=v.key,body=structuredClone(v.body);let raw='';await assert.rejects(dispatchRegistrySecurityRequest(v,{active:()=>true,save:()=>{raw=encodeRegistrySecurityRequests([v],'owner');},post:async()=>{if(error)throw error;return {job_id:'not-a-job'};}}));const read=readRegistrySecurityRequests(raw,'owner')[0];assert.equal(read.key,key);assert.deepEqual(read.body,body);assert(registrySecurityPending(read));read.closed=true;assert(!registrySecurityPending(read));await assert.rejects(dispatchRegistrySecurityRequest(read,{active:()=>true,save:()=>{},post:async()=>{throw Error('must not post');}}),/结束/);
 }
});
test('failed ACK persistence keeps a prepared key available for original lookup; never claims task success',async()=>{
 const v=create();let raw='',count=0;await assert.rejects(dispatchRegistrySecurityRequest(v,{active:()=>true,save:()=>{if(++count>1)throw Error('storage failed after ACK');raw=encodeRegistrySecurityRequests([v],'owner');},post:async()=>({job_id:'e'.repeat(32)})}),/storage/);const stored=readRegistrySecurityRequests(raw,'owner')[0];assert.equal(stored.state,'prepared');assert.equal(stored.key,v.key);assert.equal(stored.job,'');
});
test('payload sent to the transport is detached, and changed original identity cannot be saved as a later success',async()=>{
 const v=create();const original=structuredClone(v.body);await dispatchRegistrySecurityRequest(v,{active:()=>true,save:()=>{},post:async(_path,body)=>{body.settings.profile='strict';return {job_id:'f'.repeat(32)};}});assert.deepEqual(v.body,original);
 const changed=create();let saved;await assert.rejects(dispatchRegistrySecurityRequest(changed,{active:()=>true,save:()=>{saved=encodeRegistrySecurityRequests([changed],'owner');},post:async()=>{changed.body.expected_sha256='c'.repeat(64);return {job_id:'f'.repeat(32)};}}),/身份/);assert.equal(readRegistrySecurityRequests(saved,'owner')[0].body.expected_sha256,'a'.repeat(64));
});
