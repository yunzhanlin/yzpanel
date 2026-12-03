import { test } from 'node:test';
import assert from 'node:assert/strict';
import { websiteProjectMatches, websiteRootPath, sortWebsiteRows } from '../web/src/websiteWorkspace.ts';
const site=(id,domain,php,mode)=>({id,domain,php_version_id:php,status:'running',name:domain,slug:'site',runtime_instance_id:'',settings_revision:0,created_at:'2026-11-28T00:00:00Z',settings:{domains:[],mode}});
test('project membership comes from the configured mode and PHP binding, never guessed names or ports',()=>{
 const files=site('1','python-api.example.test','','files'),proxy=site('2','php.example.test','','proxy'),php=site('3','static.example.test','php-8.5.6','files');
 assert.equal(websiteProjectMatches(files,'php'),true);assert.equal(websiteProjectMatches(files,'html'),true);
 assert.equal(websiteProjectMatches(proxy,'proxy'),true);assert.equal(websiteProjectMatches(proxy,'php'),false);assert.equal(websiteProjectMatches(proxy,'html'),false);
 assert.equal(websiteProjectMatches(php,'html'),false);
});
test('sorting is stable by identity and leaves the live inventory order intact',()=>{
 const rows=[site('2','b.test','','files'),site('1','a.test','','files'),site('3','b.test','','files')];
 assert.deepEqual(sortWebsiteRows(rows,'domain',1).map(x=>x.id),['1','2','3']);
 assert.deepEqual(sortWebsiteRows(rows,'domain',-1).map(x=>x.id),['3','2','1']);
 assert.deepEqual(rows.map(x=>x.id),['2','1','3']);
});
test('directory link preserves the actual site ID and selected document subdirectory',()=>{
 const row=site('a'.repeat(32),'a.example.test','','files');row.settings.document_root='app/public';
 assert.equal(websiteRootPath(row),'/srv/panel/sites/'+row.id+'/public/app/public');
});

import fs from 'node:fs';
import ts from '../web/node_modules/typescript/lib/typescript.js';
const menuSource=fs.readFileSync(new URL('../web/src/menuPermissions.ts',import.meta.url),'utf8');
const menuCode=ts.transpileModule(menuSource,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText;
const {websiteCapabilities}=await import('data:text/javascript;base64,'+Buffer.from(menuCode).toString('base64'));
const component=fs.readFileSync(new URL('../web/src/WebsiteWorkspace.vue',import.meta.url),'utf8');
const handlerSource=component.slice(component.indexOf('async function loadBackups()'),component.indexOf('\nconst backupCount='));
const handlerCode=ts.transpileModule(handlerSource,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText;
function backupHarness(access, api) {
 const plan={value:access},backups={value:[{id:'previous-private-record'}]},backupError={value:'previous error'},readingBackups={value:true};
 const capabilities={get value(){return websiteCapabilities(plan.value);}};
 const load=new Function('props','capabilities','backups','backupError','readingBackups','let readEpoch=0;'+handlerCode+';return loadBackups;')({api},capabilities,backups,backupError,readingBackups);
 return {plan,load,backups,backupError,readingBackups};
}
test('actual website backup reader never sends a forbidden request or shows an old account record',async()=>{
 for(const plan of [null,{role:'viewer',menu_ids:['sites']},{role:'operator',menu_ids:['sites','files']},{role:'admin',menu_ids:['sites']}]) {
  const h=backupHarness(plan,()=>assert.fail('forbidden global backup read'));
  await h.load();assert.deepEqual(h.backups.value,[]);assert.equal(h.backupError.value,'');assert.equal(h.readingBackups.value,false);
 }
});
test('actual website backup reader drops both a late result and late error after permission loss',async()=>{
 for(const fail of [false,true]) {
  let finish;const pending=new Promise((resolve,reject)=>{finish=()=>fail?reject(Error('old account error')):resolve({backups:[{id:'old account private backup'}]});});
  const h=backupHarness({role:'admin',menu_ids:['system-tools']},()=>pending);
  const old=h.load();h.plan.value={role:'viewer',menu_ids:['sites']};await h.load();finish();await old;
  assert.deepEqual(h.backups.value,[]);assert.equal(h.backupError.value,'');assert.equal(h.readingBackups.value,false);
 }
});
test('actual website backup reader accepts only the newest permitted result and preserves a real read failure',async()=>{
 let finish;const calls=[];const h=backupHarness({role:'admin',menu_ids:['sites','system-tools']},path=>{calls.push(path);if(calls.length===1)return new Promise(resolve=>finish=resolve);return Promise.resolve({backups:[{id:'current'}]});});
 const old=h.load();await h.load();finish({backups:[{id:'obsolete'}]});await old;
 assert.deepEqual(calls,['/backups','/backups']);assert.deepEqual(h.backups.value,[{id:'current'}]);assert.equal(h.readingBackups.value,false);
 const failure=backupHarness({role:'admin',menu_ids:['system-tools']},async()=>{throw Error('unavailable');});await failure.load();assert.deepEqual(failure.backups.value,[]);assert.equal(failure.backupError.value,'unavailable');
});
