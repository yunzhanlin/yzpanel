import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import ts from '../web/node_modules/typescript/lib/typescript.js';

const source = fs.readFileSync(new URL('../web/src/menuPermissions.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source, { compilerOptions: {target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext} }).outputText;
const {validAccessPlan,canOpenView,canReadPath,menuPermissionIDs} = await import('data:text/javascript;base64,' + Buffer.from(js).toString('base64'));
test('front-end catalog matches backend IDs and malformed plans fail closed', () => {
  const backend = fs.readFileSync(new URL('../internal/core/menu_permissions.go',import.meta.url),'utf8');
  for (const id of menuPermissionIDs) assert(backend.includes('{"'+id+'",'));
  for (const plan of [null,{}, {role:'root',menu_ids:[]},{role:'viewer',menu_ids:['terminal']},{role:'admin',menu_ids:['files','files']},{role:'admin',menu_ids:['future']},{role:'viewer',menu_ids:'files'}]) assert.equal(validAccessPlan(plan),false);
});
test('restricted navigation and refresh query gating retain the role ceiling', () => {
  const reader={role:'viewer',menu_ids:['files']};
  assert(validAccessPlan(reader));
  assert(canOpenView(reader,'files')); assert(canOpenView(reader,'account'));
  for(const key of ['overview','sites','terminal','audit','jobs','backups','runtimes','panel-access']) assert(!canOpenView(reader,key),key);
  assert(canReadPath(reader,'/sites'));
  for(const path of ['/overview','/sites/traffic','/certificates','/jobs','/software','/notifications?limit=30','/app-registry?refresh=1']) assert(!canReadPath(reader,path),path);
  const noMenus={role:'admin',menu_ids:[]};
  assert(canOpenView(noMenus,'account')); assert(canReadPath(noMenus,'/account'));
  assert(!canReadPath(noMenus,'/sites'));
  const storeOnly={role:'admin',menu_ids:['runtimes']};
  assert(canReadPath(storeOnly,'/app-registry?refresh=1')); assert(!canOpenView(storeOnly,'security'));
});
const {websiteCapabilities} = await import('data:text/javascript;base64,' + Buffer.from(js).toString('base64'));
test('website controls honor role plus the exact menu needed by each global resource', () => {
  const none = Object.fromEntries(Object.keys(websiteCapabilities(null)).map(k => [k,false]));
  for(const plan of [null, {role:'admin',menu_ids:['sites','unknown']}, {role:'viewer',menu_ids:['sites','security']}]) assert.deepEqual(websiteCapabilities(plan),none);
  const reader=websiteCapabilities({role:'viewer',menu_ids:['sites','files']});
  assert.deepEqual(Object.keys(reader).filter(k=>reader[k]),['files']);
  const operator=websiteCapabilities({role:'operator',menu_ids:['sites','files']});
  assert.deepEqual(Object.keys(operator).filter(k=>operator[k]),['toggle','files']);
  const siteAdmin=websiteCapabilities({role:'admin',menu_ids:['sites']});
  for(const k of ['create','archive','settings','certificates','overview','toggle']) assert.equal(siteAdmin[k],true,k);
  for(const k of ['php','backups','jobs','runtimes','security','waf','node','files']) assert.equal(siteAdmin[k],false,k);
  const toolsAdmin=websiteCapabilities({role:'admin',menu_ids:['system-tools','audit','runtimes','security']});
  for(const k of ['backups','jobs','runtimes','security','node']) assert.equal(toolsAdmin[k],true,k);
  for(const k of ['create','archive','settings','certificates','overview','toggle','php','waf']) assert.equal(toolsAdmin[k],false,k);
  for(const value of Object.values(websiteCapabilities({role:'admin',menu_ids:[...menuPermissionIDs]}))) assert.equal(value,true);
});

test('Docker navigation requires the same admin and system-tools permission as the manager', () => {
  assert.equal(canOpenView({role:'admin',menu_ids:['system-tools']},'docker'),true);
  for(const plan of [null,{role:'admin',menu_ids:['runtimes']},{role:'viewer',menu_ids:['overview']},{role:'operator',menu_ids:['system-tools']}])
    assert.equal(canOpenView(plan,'docker'),false);
});
