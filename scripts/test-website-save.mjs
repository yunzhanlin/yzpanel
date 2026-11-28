import {test} from 'node:test';
import assert from 'node:assert/strict';
import {saveWebsiteConfiguration} from '../web/src/websiteSave.ts';
const request=()=>({siteId:'a'.repeat(32),revision:4,settings:{domains:['alias.test'],index_files:['index.html']}});
test('Save validates before committing the exact frozen settings and returned digest',async()=>{
 const r=request(),events=[];
 await saveWebsiteConfiguration(r,{current:()=>true,preview:async body=>{events.push(['preview',structuredClone(body)]);r.settings.domains=['later.test'];return {revision:4,config_sha:'b'.repeat(64)};},commit:async body=>{events.push(['commit',body]);return {job_id:'c'.repeat(32)};}});
 assert.deepEqual(events.map(x=>x[0]),['preview','commit']);assert.deepEqual(events[1][1],{settings:{domains:['alias.test'],index_files:['index.html']},expected_revision:4,expected_config_sha:'b'.repeat(64)});
});
test('validation failures never dispatch a configuration write',async()=>{
 let writes=0;await assert.rejects(saveWebsiteConfiguration(request(),{current:()=>true,preview:async()=>{throw Error('nginx check failed');},commit:async()=>{writes++;return {job_id:''};}}),/nginx check failed/);assert.equal(writes,0);
});
test('closed or replaced website and edited form reject an in-flight result',async()=>{
 for(const reason of ['closed','new-site','edit']){let active=true,writes=0;await assert.rejects(saveWebsiteConfiguration(request(),{current:()=>active,preview:async()=>{active=false;return {revision:4,config_sha:'b'.repeat(64)};},commit:async()=>{writes++;return {job_id:''};}}),/设置已变化/);assert.equal(writes,0,reason);}
});
test('wrong revision or malformed digest cannot be used to apply settings',async()=>{
 for(const reply of [{revision:3,config_sha:'b'.repeat(64)},{revision:4,config_sha:'bad'}]){let writes=0;await assert.rejects(saveWebsiteConfiguration(request(),{current:()=>true,preview:async()=>reply,commit:async()=>{writes++;return {job_id:''};}}),/配置校验结果无效/);assert.equal(writes,0);}
});
