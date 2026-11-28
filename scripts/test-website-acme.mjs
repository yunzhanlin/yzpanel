import {test} from 'node:test';
import assert from 'node:assert/strict';
import {websiteACMEAdmission,websiteACMEPayload} from '../web/src/websiteACME.ts';
const site=()=>({id:'b'.repeat(32),name:'site',domain:'app.example.org',status:'running',settings:{public_ingress:true,domains:['www.example.org']}});
const form=()=>({provider:'letsencrypt',email:'operator@example.org',accepted:true,autoRenew:true,redirect:false});
const info={id:'letsencrypt',name:"Let's Encrypt",test:false,terms:'https://letsencrypt.org/current-terms'};
test('website request binds all live domains, issuer, current consent and deployment options',()=>{
 const s=site(),f=form(),p=websiteACMEPayload(s,f,info,undefined,false);
 s.settings.domains.push('later.example.org');f.redirect=true;
 assert.deepEqual(p.expected_domains,['app.example.org','www.example.org']);assert.equal(p.redirect,false);assert.equal(p.provider,'letsencrypt');assert.equal(p.accept_terms,true);
});
test('dirty, stopped, private ingress and reserved domains fail before any request',()=>{
 assert.match(websiteACMEAdmission(site(),'letsencrypt',true),/保存/);
 const stopped=site();stopped.status='stopped';assert.match(websiteACMEAdmission(stopped,'letsencrypt',false),/启动/);
 const closed=site();closed.settings.public_ingress=false;assert.match(websiteACMEAdmission(closed,'letsencrypt',false),/80/);
 for(const suffix of ['invalid','test','localhost','local','example']){const s=site();s.domain='example.'+suffix;assert.match(websiteACMEAdmission(s,'letsencrypt',false),/公网证书/);assert.equal(websiteACMEAdmission(s,'pebble',false),'');}
});
test('old issuer, changed terms, absent consent and malformed email are rejected',()=>{
 const f=form();f.accepted=false;
 for(const ca of [null,{...info,id:'other'}])assert.throws(()=>websiteACMEPayload(site(),form(),ca,undefined,false),/CA/);
 assert.throws(()=>websiteACMEPayload(site(),f,info,{provider:'letsencrypt',terms_url:'https://old.example.org/terms',terms_accepted_at:'yesterday'},false),/确认/);
 assert.throws(()=>websiteACMEPayload(site(),f,info,{provider:'other',terms_url:info.terms,terms_accepted_at:'yesterday'},false),/确认/);
 assert.equal(websiteACMEPayload(site(),f,info,{provider:'letsencrypt',terms_url:info.terms,terms_accepted_at:'yesterday'},false).accept_terms,true);
 for(const email of ['', 'operator', 'x\ny@example.org'])assert.throws(()=>websiteACMEPayload(site(),{...form(),email},info,undefined,false),/邮箱/);
});
test('local test CA with no external terms can be requested without a nonexistent checkbox',()=>{
 const p=websiteACMEPayload(site(),{...form(),provider:'pebble',accepted:false},{id:'pebble',name:'test',test:true},undefined,false);assert.equal(p.provider,'pebble');assert.equal(p.terms_url,'');
});
test('second production issuer requires local EAB readiness and keeps credentials out of original order',()=>{
 const ca={id:'zerossl',name:'ZeroSSL',test:false,eab_required:true,terms:'https://ca.example.org/current-terms'};
 const f={...form(),provider:'zerossl'};
 assert.throws(()=>websiteACMEPayload(site(),f,ca,undefined,false),/EAB/);
 const p=websiteACMEPayload(site(),f,ca,undefined,false,true);
 assert.equal(p.provider,'zerossl');assert.equal(p.terms_url,ca.terms);
 assert.deepEqual(Object.keys(p).sort(),['site_id','provider','email','terms_url','accept_terms','auto_renew','redirect','expected_domains'].sort());
 assert.equal('hmac_key'in p,false);assert.equal('key_id'in p,false);
});
