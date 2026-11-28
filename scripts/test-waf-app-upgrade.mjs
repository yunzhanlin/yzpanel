import { test } from 'node:test';
import assert from 'node:assert/strict';
import { WAF_UPGRADE_STORAGE_KEY, wafSharedUpdateAvailable, readWafUpgradeIntent, ensureWafUpgradeJob, readWafUpgradeJob, completeWafUpgradeTracking } from '../web/src/wafAppUpgrade.ts';
const key='a'.repeat(32), jobID='b'.repeat(32);
function storage() { const values=new Map(); return { getItem:k=>values.get(k)??null,setItem:(k,v)=>values.set(k,v),removeItem:k=>values.delete(k) }; }
test('only known old installed Nginx versions offer the compiled shared update',()=>{
  for(const v of ['2.0.1','2.1.0','2.1.1','2.2.0','2.3.0','2.4.0','2.5.0','2.5.1','2.5.2']) assert.equal(wafSharedUpdateAvailable(v,'2.6.0',true),true);
  for(const v of ['2.6.0','2.6.1','2.5.2-dev','',undefined]) assert.equal(wafSharedUpdateAvailable(v,'2.6.0',true),false);
  assert.equal(wafSharedUpdateAvailable('2.5.2','2.6.0-dev',true),false);
  assert.equal(wafSharedUpdateAvailable('2.5.2','2.6.0',false),false);
  assert.equal(wafSharedUpdateAvailable('2.5.2','2.6.0',true,true),false);
});
test('a lost queue response preserves the original key and known jobs never POST again',async()=>{
  const s=storage();let posts=0;
  const api=async(path,method,body,k)=>{assert.equal(path,'/software/nginx-waf/update');assert.equal(method,'POST');assert.deepEqual(body,{});assert.equal(k,key);assert.equal(readWafUpgradeIntent(s)?.key,key);if(++posts===1) throw new Error('response lost');return {job_id:jobID};};
  await assert.rejects(ensureWafUpgradeJob(api,s,()=>key),/response lost/);
  const intent=await ensureWafUpgradeJob(api,s,()=>{assert.fail('rotated pending request');});
  assert.equal(intent.jobID,jobID);assert.equal(posts,2);
  assert.deepEqual(await ensureWafUpgradeJob(()=>assert.fail('known job reposted'),s,()=>assert.fail('new key')),intent);
  const job=await readWafUpgradeJob(async(path,method)=>{assert.equal(path,'/jobs/'+jobID);assert.equal(method,undefined);return {id:jobID,target_id:'nginx-waf',kind:'software_update',state:'succeeded',error:''};},intent);
  assert.equal(job.state,'succeeded');completeWafUpgradeTracking(s,intent);assert.equal(readWafUpgradeIntent(s),undefined);
});
test('unverified original jobs and malformed stored intents never become a new update',async()=>{
  for(const raw of ['[]','null','{bad',JSON.stringify({version:'2.6.0',key:'bad'}),JSON.stringify({version:'2.6.1',key}),JSON.stringify({version:'2.6.0',key,settings:{profile:'off'}})]) {
    const s=storage();s.setItem(WAF_UPGRADE_STORAGE_KEY,raw);
    await assert.rejects(ensureWafUpgradeJob(()=>assert.fail('malformed intent posted'),s,()=>key));assert.equal(s.getItem(WAF_UPGRADE_STORAGE_KEY),raw);
  }
  const intent={version:'2.6.0',key,jobID};
  for(const edit of [{id:key},{target_id:'apache-waf'},{kind:'software_configure'},{state:'unknown'}]) {
    await assert.rejects(readWafUpgradeJob(async()=>({id:jobID,target_id:'nginx-waf',kind:'software_update',state:'succeeded',error:'',...edit}),intent));
  }
});
test('storage failure before dispatch sends nothing, and completion cannot erase another intent',async()=>{
  const s=storage();s.setItem=()=>{throw new Error('storage unavailable');};
  await assert.rejects(ensureWafUpgradeJob(()=>assert.fail('dispatched without persisted identity'),s,()=>key),/storage unavailable/);
  const newer=storage();newer.setItem(WAF_UPGRADE_STORAGE_KEY,JSON.stringify({version:'2.6.0',key:'c'.repeat(32),jobID}));
  completeWafUpgradeTracking(newer,{version:'2.6.0',key,jobID});assert.equal(readWafUpgradeIntent(newer).key,'c'.repeat(32));
});
