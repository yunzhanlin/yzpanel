import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {createRequire} from 'node:module';
import {acmeDomainIntent,readACMEOrderRequest,encodeACMEOrderRequest,acmeOrderPending,dispatchACMEOrder} from '../web/src/acmeOrderRequest.ts';
const {reactive}=createRequire(new URL('../web/package.json',import.meta.url))('vue');
function fixture(){
 const payload={site_id:'b'.repeat(32),provider:'pebble',email:'operator@example.test',terms_url:'data:text/plain,local-test',accept_terms:true,auto_renew:true,redirect:false,expected_domains:acmeDomainIntent(['www.example.test','app.example.test'])};
 const record={format:1,actor:'admin',key:randomUUID(),payload,state:'prepared',job:'',closed:false};
 const saves=[],calls=[],orders=new Map();let active=true,lose=true,fail=-1;
 const io={active:()=>active,save(v){if(saves.length===fail)throw Error('storage unavailable');saves.push(encodeACMEOrderRequest(v,'admin'));},async post(body,key){calls.push({body:structuredClone(body),key});let v=orders.get(key);if(!v){v={job_id:'a'.repeat(32)};orders.set(key,v)}if(lose){lose=false;throw Error('registered then response lost')}return v;}};
 return {record,saves,calls,orders,io,stop(){active=false},noLoss(){lose=false},failSave(i){fail=i}};
}
test('original CA/domains/consent/options/key retained across response loss and reload; no automatic retry',async()=>{
 const h=fixture();await assert.rejects(dispatchACMEOrder(h.record,h.io),/response lost/);assert.ok(acmeOrderPending(h.record));assert.equal(h.calls.length,1);
 const raw=h.saves.at(-1),old=readACMEOrderRequest(raw,'admin');assert.equal(encodeACMEOrderRequest(old,'admin'),raw);assert.equal(h.calls.length,1);
 assert.equal(await dispatchACMEOrder(old,h.io),'a'.repeat(32));assert.deepEqual(h.calls[0],h.calls[1]);assert.equal(h.orders.size,1);assert.equal(old.state,'registered');assert.ok(!acmeOrderPending(old));
 assert.equal(await dispatchACMEOrder(old,h.io),'a'.repeat(32));assert.equal(h.calls.length,2);
});
test('initial storage failure blocks POST; failed ACK storage keeps a prepared original',async()=>{
 const h=fixture();h.failSave(0);await assert.rejects(dispatchACMEOrder(h.record,h.io),/storage/);assert.equal(h.calls.length,0);
 const ack=fixture();ack.noLoss();ack.failSave(1);await assert.rejects(dispatchACMEOrder(ack.record,ack.io),/storage/);const old=readACMEOrderRequest(ack.saves[0],'admin');ack.failSave(-1);await dispatchACMEOrder(old,ack.io);assert.equal(ack.orders.size,1);assert.deepEqual(ack.calls[0],ack.calls[1]);
});
test('Vue reactive payload becomes an independent plain request',async()=>{
 const h=fixture(),v=reactive(h.record);h.io.post=async(body,key)=>{assert.notEqual(body,v.payload);assert.notEqual(body.expected_domains,v.payload.expected_domains);assert.deepEqual(body.expected_domains,['app.example.test','www.example.test']);return {job_id:'a'.repeat(32)}};
 await dispatchACMEOrder(v,h.io);assert.equal(v.state,'registered');
});
test('session disposal before POST or before late response blocks writes',async()=>{
 const h=fixture();h.io.save=v=>{h.saves.push(JSON.stringify(v));h.stop()};await dispatchACMEOrder(h.record,h.io);assert.equal(h.calls.length,0);
 const late=fixture();late.io.post=async()=>{late.stop();return {job_id:'a'.repeat(32)}};await dispatchACMEOrder(late.record,late.io);assert.equal(late.saves.length,1);
});
test('changed domain/CA/consent during save or dispatch cannot replace the original',async()=>{
 for(const mutate of [v=>v.payload.expected_domains=['later.example.test'],v=>v.payload.provider='letsencrypt',v=>v.payload.accept_terms=false]){
  const h=fixture();h.io.save=v=>{h.saves.push(JSON.stringify(v));mutate(h.record)};await assert.rejects(dispatchACMEOrder(h.record,h.io),/保存期间/);assert.equal(h.calls.length,0);
 }
 const h=fixture(),body=structuredClone(h.record.payload);h.io.post=async()=>{h.record.payload.terms_url='https://new.example.test/terms';return {job_id:'a'.repeat(32)}};await assert.rejects(dispatchACMEOrder(h.record,h.io),/身份变化/);assert.equal(h.saves.length,1);assert.deepEqual(JSON.parse(h.saves[0]).payload,body);
});
test('closed request and invalid ACK do not start fresh work',async()=>{
 const h=fixture();h.record.closed=true;await assert.rejects(dispatchACMEOrder(h.record,h.io),/结束/);assert.equal(h.calls.length+h.saves.length,0);
 for(const reply of [null,{}, {job_id:'invalid'}]){const f=fixture();f.io.post=async()=>reply;await assert.rejects(dispatchACMEOrder(f.record,f.io),/回执/);assert.equal(f.record.state,'unknown');assert.equal(f.record.job,'')}
});
test('all HTTP outcomes retain original request without reaccepting later terms',async()=>{
 for(const message of ['401','409 domains changed','409 terms changed','503 CA unavailable']){const h=fixture();let n=0;h.io.post=async()=>{n++;throw Error(message)};await assert.rejects(dispatchACMEOrder(h.record,h.io));assert.equal(n,1);assert.equal(h.record.state,'unknown');assert.equal(JSON.parse(h.saves.at(-1)).payload.terms_url,'data:text/plain,local-test')}
});
test('domain context is bounded, canonical and rejects IP, duplicates and malformed names',()=>{
 assert.deepEqual(acmeDomainIntent(['www.example.test','app.example.test']),['app.example.test','www.example.test']);
 for(const domains of [[],Array(22).fill('www.example.test'),['UPPER.example.test'],['192.168.1.2'],['../etc'],['example.test','example.test']])assert.throws(()=>acmeDomainIntent(domains));
});
test('malformed or expanded records and absent consent are not replaced',()=>{
 for(const mutate of [v=>v.actor='other',v=>v.format=true,v=>v.payload.accept_terms=false,v=>v.payload.password='secret',v=>v.payload.expected_domains=null,v=>v.payload.expected_domains.reverse(),v=>v.payload.site_id='../etc',v=>v.payload.terms_url='x\nheader',v=>v.job='a'.repeat(32)]){const v=fixture().record;mutate(v);assert.throws(()=>readACMEOrderRequest(JSON.stringify(v),'admin'))}
 assert.throws(()=>readACMEOrderRequest('{','admin'));assert.throws(()=>readACMEOrderRequest(' '.repeat(16385),'admin'));
});
