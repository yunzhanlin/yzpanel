import {test} from 'node:test';
import assert from 'node:assert/strict';
import {installedNginxTargets,boundNginxProgram,engineCompatibility,parseWafBuildIntent,submitWafBuild,lookupWafBuild} from '../web/src/wafEngineTargets.ts';
const target='nginx-1.30.4',key='a'.repeat(32),job='b'.repeat(32);
const inventory={installed:[{id:'nginx-system',family:'nginx',version:'nginx version: nginx/1.22.1',status:'verified_base'},{id:target,family:'nginx',version:'1.30.4',status:'installed'},{id:'nginx-1.31.5',family:'nginx',version:'1.31.5',status:'quarantined'},{id:'php-8.4.25',family:'php',version:'8.4.25',status:'installed'}],catalog:[{family:'nginx',releases:[{id:target},{id:'nginx-1.31.5'}]}],active_nginx:'nginx-system',nginx_selection_state:'committed'};
const targets=installedNginxTargets(inventory);
const ready={job_id:job,state:'ready',nginx_program_id:target,nginx_release_id:target,integrity_verified:true,module_abi_validated:true,build_only:true,steps:[]};
test('only installed supported Nginx targets are selectable, never retired/PHP/path inputs',()=>{
 assert.deepEqual(targets.map(x=>x.id),['nginx-system',target]);
 assert.match(targets[0].label,/1.22.1/);
 for(const id of ['../nginx','/usr/sbin/nginx','nginx-9.9.9']) assert.equal(installedNginxTargets({...inventory,installed:[{id,family:'nginx',version:'9.9.9',status:'installed'}]}).length,0);
 assert.throws(()=>installedNginxTargets({...inventory,installed:[inventory.installed[0],inventory.installed[0]]}));
});
test('program identity is authoritative; matching version text cannot infer a missing binding',()=>{
 assert.equal(boundNginxProgram({...ready,nginx_program_id:undefined,nginx_release_id:undefined,nginx_version:'1.22.1'}),'');
 assert.equal(boundNginxProgram({...ready,nginx_release_id:'nginx-system'}),'');
 assert.equal(boundNginxProgram({...ready,nginx_release_id:undefined}),target);
 assert.equal(boundNginxProgram({...ready,nginx_program_id:undefined}),target);
});
test('inactive ready builds remain visible but cannot be activated for another current program',()=>{
 assert.equal(engineCompatibility(ready,targets,'nginx-system',true).selectable,false);
 assert.match(engineCompatibility(ready,targets,'nginx-system',true).label,/预构建/);
 assert.equal(engineCompatibility(ready,targets,target,true).selectable,true);
 for(const e of [{...ready,integrity_verified:false},{...ready,module_abi_validated:false},{...ready,build_only:false},{...ready,state:'running'},{...ready,nginx_program_id:undefined,nginx_release_id:undefined}]) assert.equal(engineCompatibility(e,targets,target,true).selectable,false);
 for(const [active,known]of [['',true],[target,false]])assert.equal(engineCompatibility(ready,targets,active,known).selectable,false);
 assert.equal(engineCompatibility(ready,[],target,true).selectable,false);
});
test('pending intent is a closed, bounded target and key, never a new target on refresh',()=>{
 assert.deepEqual(parseWafBuildIntent(JSON.stringify({key,target})),{key,target});
 for(const raw of ['null','{}',JSON.stringify({key,target,job_id:job}),JSON.stringify({key:'bad',target}),JSON.stringify({key,target:'/usr/sbin/nginx'})])assert.equal(parseWafBuildIntent(raw),undefined);
});
test('manual retries preserve the exact key and target; read-only lookup never submits builds',async()=>{
 const calls=[];const api=async(path,method,body,idempotencyKey)=>{calls.push({path,method,body,idempotencyKey});return path.includes('/requests/')?{found:true,job_id:job,nginx_release_id:target}:{job_id:job};};
 assert.equal(await submitWafBuild(api,{key,target}),job);assert.equal(await submitWafBuild(api,{key,target}),job);
 assert.deepEqual(calls[0],calls[1]);assert.deepEqual(calls[0].body,{nginx_release_id:target});assert.equal(calls[0].idempotencyKey,key);
 assert.equal(await lookupWafBuild(api,{key,target}),job);assert.equal(calls[2].method,undefined);assert.equal(calls.filter(x=>x.method==='POST').length,2);
});
test('lost queue reply is resolved using GET, without resubmitting a native build',async()=>{
 let posts=0;const api=async(path,method)=>{if(method==='POST'){posts++;throw new Error('connection closed after queue commit');}return {found:true,job_id:job,nginx_release_id:target};};
 await assert.rejects(submitWafBuild(api,{key,target}));assert.equal(await lookupWafBuild(api,{key,target}),job);assert.equal(posts,1);
});
test('absence and mismatched lookup replies cannot be presented as an accepted build',async()=>{
 assert.equal(await lookupWafBuild(async()=>({found:false,nginx_release_id:target}),{key,target}),undefined);
 for(const out of [{found:true,job_id:job,nginx_release_id:'nginx-system'},{found:true,job_id:'bad',nginx_release_id:target},{found:false,job_id:job,nginx_release_id:target}]) await assert.rejects(lookupWafBuild(async()=>out,{key,target}));
 let calls=0;await assert.rejects(submitWafBuild(async()=>{calls++;return {job_id:job};},{key,target:'../nginx'}));assert.equal(calls,0);
});
