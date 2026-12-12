import {test} from 'node:test';import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';import {createHash} from 'node:crypto';
import {beforeLocalStoreApp,localStoreAppEdits} from './local-store-baseline.mjs';
import {beforePHPNovemberRelease} from './php-november-baseline.mjs';
import {beforePanelShell,beforeStoreWorkspaceDesign,beforeMySQLStorageMove,beforeMySQLWorkspaceOpen,beforeDockerWorkspaceOpen,beforePhpWorkspaceOpen,beforeStoreNginxManage,beforeRegistryHealthBadge,beforeWafWorkspace, beforeStoreComposeReadiness, beforeStoreComposeNotice, beforeStoreNginxIngress, beforeStoreModulePrerequisite} from './integration-baseline.mjs';
const file='web/src/App.vue';
const observed=beforePhpWorkspaceOpen(file,beforeDockerWorkspaceOpen(file,beforeMySQLWorkspaceOpen(file,beforeMySQLStorageMove(file,beforeStoreWorkspaceDesign(file,beforePanelShell(file,readFileSync(new URL('../'+file,import.meta.url),'utf8')))))));
const beforeIngress=beforeStoreNginxIngress(file,beforeStoreModulePrerequisite(file,beforeWafWorkspace(file,beforeRegistryHealthBadge(file,beforeStoreNginxManage(file,observed)))));
const beforeNotice=beforeStoreComposeNotice(file,beforeIngress);
const beforeReadiness=beforeStoreComposeReadiness(file,beforeNotice);
const current=beforePHPNovemberRelease(file,beforeReadiness);
const hash=s=>createHash('sha256').update(s).digest('hex');
test('reviewed local-store presentation restores the unchanged full App baseline exactly',()=>{
 assert.equal(hash(current),'cc29c9e3675c89ca3dfb61e411a9985dcd8ccca8a23ac53023a6776ceab1aeae');
 const old=beforeLocalStoreApp(current);
 assert.equal(hash(old),'21cb28dd96f3a0a4110e837f2379e39d968c31a1a023008f81d576628167c3d0');
 assert.equal(beforeLocalStoreApp(old),old);
 assert.equal(beforeLocalStoreApp(current+'\nUNREVIEWED_EXTRA'),old+'\nUNREVIEWED_EXTRA');
});
test('each altered missing or duplicated new fragment is rejected without changing historical pins',()=>{
 for(const [after]of localStoreAppEdits){
  assert.throws(()=>beforeLocalStoreApp(current.replace(after,'')));
  assert.throws(()=>beforeLocalStoreApp(current.replace(after,after+'\n'+after)));
  assert.throws(()=>beforeLocalStoreApp(current.replace(after,after.slice(0,5)+'\0'+after.slice(5))));
 }
 assert.throws(()=>beforeLocalStoreApp(current+current));
});
