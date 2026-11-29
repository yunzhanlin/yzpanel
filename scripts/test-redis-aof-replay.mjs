import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import ts from '../web/node_modules/typescript/lib/typescript.js';
import {ref,reactive,computed,watch,effectScope} from '../web/node_modules/vue/index.mjs';
const source=readFileSync(new URL('../web/src/RedisManager.vue',import.meta.url),'utf8').split('<script setup lang="ts">')[1].split('</script>')[0];
const ast=ts.createSourceFile('RedisManager.ts',source,ts.ScriptTarget.Latest,true,ts.ScriptKind.TS);
const statements=ast.statements.filter(n=>!ts.isImportDeclaration(n)&&!(ts.isExpressionStatement(n)&&n.expression.expression?.getText(ast)==='defineExpose'));
const js=ts.transpileModule(statements.map(n=>n.getText(ast)).join('\n'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText;
const id='a'.repeat(32),item={id,name:'owned-instance',port:16379,status:'running',auth_mode:'acl-password-v2'};
const names=['drawer','persistenceInstance','persistenceOpen','persistence','persistenceBusy','persistenceError','persistenceNotice','repairAOFReplay','updatePersistence'];
function deferred(){let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return{promise,resolve,reject};}
function fixture(api=async url=>url==='/redis/instances'?{instances:[item]}:{instance_id:id,aof_replay_safe:true}){
 const scope=effectScope(),calls=[],messages=[],emits=[];
 const props=reactive({csrf:'owned-original-session',access:{role:'admin',menu_ids:['databases'],site_ids:[]},installed:[],api:(...args)=>{calls.push(args);return api(...args);}});
 const b={ref,computed,watch,defineProps:()=>props,defineEmits:()=>value=>emits.push(value),ElMessage:Object.fromEntries(['success','warning','error'].map(k=>[k,v=>messages.push([k,v])])),ElMessageBox:{},onBeforeUnmount(fn){b.dispose=fn;}};
 const x=scope.run(()=>new Function('b','with(b){'+js+';return {'+names.join(',')+'};}')(b));
 x.drawer.value=true;x.persistenceInstance.value=item;x.persistenceOpen.value=true;x.persistence.value={instance_id:id,aof_replay_safe:false};let closed=false;
 return{x,props,calls,messages,emits,close(){if(!closed){closed=true;b.dispose?.();scope.stop();}}};
}
test('actual AOF repair submits once then reads the same current instance status',async()=>{
 const d=deferred(),f=fixture(async(url,method)=>method==='POST'?d.promise:url==='/redis/instances'?{instances:[item]}:{instance_id:id,aof_replay_safe:true});
 try{
  const pending=f.x.repairAOFReplay();await f.x.repairAOFReplay();assert.deepEqual(f.calls,[[`/redis/instances/${id}/restart`,'POST',{}]]);
  d.resolve({});await pending;
  assert.equal(f.calls.filter(c=>c[1]==='POST').length,1);
  assert.equal(f.calls.filter(c=>c[0]===`/redis/instances/${id}/persistence`).length,1);
  assert.equal(f.x.persistence.value.aof_replay_safe,true);assert(!f.x.persistenceBusy.value);assert(!f.x.persistenceError.value);
 }finally{f.close();}
});
test('repair cannot submit without the original database administrator, unrestricted scope or explicit unsafe status',async()=>{
 for(const change of[f=>f.props.access.role='viewer',f=>f.props.access.menu_ids=[],f=>f.props.access.site_ids=['owned-site'],f=>f.props.access=null,f=>f.props.csrf='',f=>f.x.drawer.value=false,f=>f.x.persistenceOpen.value=false,f=>f.x.persistenceBusy.value=true,f=>f.x.persistence.value={instance_id:id,aof_replay_safe:true},f=>f.x.persistence.value={instance_id:id}]){
  const f=fixture(async()=>assert.fail('unauthorized repair submitted'));try{change(f);await f.x.repairAOFReplay();assert.equal(f.calls.length,0);}finally{f.close();}
 }
});
test('late restart reply cannot read or repopulate a closed or replaced account workspace',async()=>{
 for(const change of[f=>f.x.persistenceOpen.value=false,f=>f.x.drawer.value=false,f=>f.props.csrf='replacement-session',f=>f.props.access.menu_ids=[],f=>f.close()]){
  const d=deferred(),f=fixture(()=>d.promise);try{const pending=f.x.repairAOFReplay();assert.equal(f.calls.length,1);change(f);d.resolve({});await pending;assert.equal(f.calls.length,1);assert(!f.emits.length);assert.equal(f.x.persistence.value,null);}finally{f.close();}
 }
});
test('lost restart reply remains unconfirmed without another POST or automatic snapshot',async()=>{
 const f=fixture(async()=>{throw Error('owned uncertain transport');});try{await f.x.repairAOFReplay();assert.equal(f.calls.length,1);assert.equal(f.calls[0][1],'POST');assert.equal(f.x.persistence.value.aof_replay_safe,false);assert.match(f.x.persistenceNotice.value,/未确认/);assert(f.x.persistenceError.value);assert(!f.x.persistenceBusy.value);}finally{f.close();}
});
test('actual snapshot action never submits from an unsafe or unverified replay state',async()=>{
 for(const state of[false,undefined]){const f=fixture(async()=>assert.fail('unverified snapshot'));try{f.x.persistence.value={instance_id:id,aof_replay_safe:state};await f.x.updatePersistence(true);assert.equal(f.calls.length,0);}finally{f.close();}}
});
