import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import ts from '../web/node_modules/typescript/lib/typescript.js';
const read=name=>readFileSync(new URL('../'+name,import.meta.url),'utf8');
const source=ts.transpileModule(read('web/src/softwareState.ts'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText;
const {localSoftwareVersionLabel}=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
const app={version:'1.0.54-compat10'},installed={id:'pure-ftpd',installed:true,enabled:true,healthy:true,version:'1.0.54-compat9'};
test('local fallback displays the installed receipt rather than a newer compiled handler',()=>{
 assert.equal(localSoftwareVersionLabel(app,installed),'本机已安装 v1.0.54-compat9');
 assert.equal(localSoftwareVersionLabel(app,{...installed,healthy:false}),'本机已安装 v1.0.54-compat9');
 for(const version of [undefined,'','  ',null,42])assert.equal(localSoftwareVersionLabel(app,{...installed,version}),'本机已安装 · 版本待核对');
});
test('known local absence stays distinct from missing malformed or untrusted status',()=>{
 assert.equal(localSoftwareVersionLabel(app,{...installed,installed:false,healthy:false}),'本机处理器 v1.0.54-compat10');
 for(const status of [undefined,null,{...installed,state_unknown:true},{...installed,installed:'true'},{...installed,enabled:undefined},{...installed,installed:false}])assert.equal(localSoftwareVersionLabel(app,status),'本机安装状态待核对');
});
test('actual local card binds the receipt label and module icon while retaining its existing management family',()=>{
 const vue=read('web/src/App.vue');
 assert(vue.includes('localSoftwareVersionLabel(app, softwareStatus(app.id))'));
 assert(vue.includes(`:family="app.family === 'module' ? app.id : app.family"`));
 assert(read('web/src/softwareRouting.ts').includes('app.family === "module"'));
});
