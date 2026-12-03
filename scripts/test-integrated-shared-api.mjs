import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import ts from '../web/node_modules/typescript/lib/typescript.js';
async function compiledModule(file){
 const js=ts.transpileModule(readFileSync(new URL('../web/src/'+file,import.meta.url),'utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText;
 return import('data:text/javascript;base64,'+Buffer.from(js).toString('base64'));
}
const {fetchPanelResponse,readJSONResponse}=await compiledModule('readJSONResponse.ts');
const {RegistryRequestIdentity}=await compiledModule('registryRequestIdentity.ts');
const {assertFrontendMutationCurrent}=await compiledModule('frontendRelease.ts');
const source=readFileSync(new URL('../web/src/App.vue',import.meta.url),'utf8');
const begin=source.indexOf('async function api<T>('),end=source.indexOf('const overviewReadGate =',begin);
assert(begin>=0&&end>begin);
const code=ts.transpileModule(source.slice(begin,end),{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
function fixture(){
 const values=new Map();let count=0;
 const identity=new RegistryRequestIdentity({getItem:k=>values.get(k)??null,setItem:(k,v)=>values.set(k,v),removeItem:k=>values.delete(k)},()=> (++count).toString(16).padStart(32,'0'));
 identity.bind('a'.repeat(32));
 const b={assertFrontendMutationCurrent,frontendReleaseStatus:{value:{kind:'current'}},csrf:{value:'isolated-api-session'},accessEpoch:1,registryRequestIdentity:identity,apiURL:p=>'/api'+p,randomId:()=> 'f'.repeat(32),user:{value:'fixture'},accessPlan:{value:{role:'admin'}},accountChanging:{value:false},clearAccessData:()=>{b.accessEpoch++},fetchPanelResponse,readJSONResponse};
 const api=new Function('b','with(b){'+code+';return api;}')(b);return{api,b,identity};
}
async function usingFetch(fn,run){const previous=globalThis.fetch;globalThis.fetch=fn;try{await run();}finally{globalThis.fetch=previous;}}
test('integrated API retains one signed request across a lost reply and binds an accepted original only',async()=>{
 const f=fixture(),calls=[],job='c'.repeat(32),body={expected_version:'2.4.6',expected_sha256:'d'.repeat(64)};
 await usingFetch(async(url,init)=>{calls.push({url,init});throw Error('constructed lost reply')},async()=>{await assert.rejects(f.api('/app-registry/website-analytics/update','POST',body),/无法连接/)});
 assert.equal(f.identity.list().length,1);const original=f.identity.list()[0];
 await usingFetch(async(url,init)=>{calls.push({url,init});return Response.json({job_id:job,provider:'panel-module'},{status:202})},async()=>{await f.api('/app-registry/website-analytics/update','POST',body)});
 assert.equal(calls.length,2);assert.equal(calls[0].init.headers['Idempotency-Key'],original.key);assert.equal(calls[1].init.headers['Idempotency-Key'],original.key);assert.equal(f.identity.list()[0].job,job);
});
test('integrated API fences outdated frontend before fetch and retains existing original identities',async()=>{
 const f=fixture();f.identity.begin('/app-registry/website-analytics/update',JSON.stringify({expected_version:'2.4.6',expected_sha256:'d'.repeat(64)}));f.b.frontendReleaseStatus.value={kind:'updated',detail:'fixture'};
 await usingFetch(()=>assert.fail('outdated frontend dispatched'),async()=>{await assert.rejects(f.api('/docker/projects','POST',{}),/请先刷新/)});assert.equal(f.identity.list().length,1);
});
test('integrated API forwards cancellation and preserves explicit pre-dispatch failure without coercion',async()=>{
 for(const marker of [true,false,'true',undefined]){
  const f=fixture(),controller=new AbortController();let seen;
  await usingFetch(async(_url,init)=>{seen=init;return Response.json({error:'fixture rejection',request_not_accepted:marker},{status:409})},async()=>{await assert.rejects(f.api('/docker/projects','POST',{},'e'.repeat(32),controller.signal),e=>e.status===409&&e.requestNotAccepted===(marker===true))});
  assert.equal(seen.signal,controller.signal);assert.equal(seen.headers['Idempotency-Key'],'e'.repeat(32));assert.equal(f.identity.list().length,0);
 }
});
test('integrated API rejects late account results and never certifies a gateway response as not submitted',async()=>{
 const f=fixture();await usingFetch(async()=>{f.b.accessEpoch++;return Response.json({sensitive:'old account'})},async()=>{await assert.rejects(f.api('/docker/projects'),/账户会话已改变/)});
 await usingFetch(async()=>Response.json({error:'fixture',request_not_accepted:true},{status:503}),async()=>{await assert.rejects(f.api('/docker/projects','POST',{},'e'.repeat(32)),e=>e.status===503&&e.requestNotAccepted===false)});
});
