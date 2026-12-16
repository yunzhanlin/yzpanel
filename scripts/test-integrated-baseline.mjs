import test from 'node:test';import assert from 'node:assert/strict';import {readFileSync} from 'node:fs';import {createHash} from 'node:crypto';
import {beforeQuota,quotaShell,beforeSiteLimits,siteLimitsShell,beforeQingya,qingyaShell,beforePanelShell,panelShellBaseline,beforeStoreWorkspaceDesign,storeWorkspaceDesignBaseline,beforeMemcachedUpgradeObservation,memcachedUpgradeObservationBaseline,beforeProgramQueueBudget,programQueueBudgetBaseline,beforeMySQLStorageMove,mysqlStorageMoveBaseline,beforeMySQLWorkspaceOpen,mysqlWorkspaceOpenBaseline,beforeDockerWorkspaceOpen,dockerWorkspaceOpenBaseline,beforePhpWorkspaceOpen,phpWorkspaceOpenBaseline,beforeStoreNginxManage,storeNginxManageBaseline,beforeRegistryHealthBadge,registryHealthBadgeBaseline,beforeWafWorkspace,wafWorkspaceBaseline,beforeStoreComposeReadiness,composeReadinessBaseline,beforeStoreComposeNotice,composeNoticeBaseline,beforeStoreNginxIngress,nginxIngressBaseline,beforeStoreModulePrerequisite,modulePrerequisiteBaseline,beforeStoreDockerHostReview,dockerHostReviewBaseline,beforeStoreComposeStopped,composeStoppedBaseline,reverseIntegration} from './integration-baseline.mjs';
import {beforeLocalStoreApp} from './local-store-baseline.mjs';
import {beforePHPNovemberRelease,phpNovemberBaseline} from './php-november-baseline.mjs';
const record=JSON.parse(readFileSync(new URL('./integration-baseline-hunks.json',import.meta.url),'utf8'));
const sha=s=>createHash('sha256').update(s).digest('hex');
for(const [file,plan] of Object.entries(record.files))test('exact integrated source reverse preserves prior full pin and rejects altered hunks: '+file,()=>{
 const raw=readFileSync(new URL('../'+file,import.meta.url),'utf8');
 const source=beforePanelShell(file,raw);
 if(file===panelShellBaseline.file) {
  assert.equal(sha(raw),quotaShell.current_sha256);
  assert.equal(sha(beforeQuota(file,raw)),siteLimitsShell.current_sha256);
  assert.throws(()=>beforeQuota(file,raw+quotaShell.changes[0].current));
  assert.equal(sha(beforeSiteLimits(file,raw)),siteLimitsShell.previous_sha256);
  assert.equal(siteLimitsShell.previous_sha256,qingyaShell.current_sha256);
  for(const fragment of siteLimitsShell.changes) {
   assert.throws(()=>beforeSiteLimits(file,raw+fragment.current));
   assert.throws(()=>beforePanelShell(file,raw.replace(fragment.current,'UNREVIEWED_CHANGE')));
  }
  assert.equal(sha(beforeQingya(file,raw)),qingyaShell.previous_sha256);
  assert.equal(qingyaShell.previous_sha256,panelShellBaseline.current_sha256);
  for(const fragment of qingyaShell.changes) {
   assert.throws(()=>beforeQingya(file,raw+fragment.current));
   assert.throws(()=>beforePanelShell(file,raw.replace(fragment.current,'UNREVIEWED_CHANGE')));
  }
  assert.equal(sha(source),panelShellBaseline.previous_sha256);
  assert.equal(beforePanelShell(file,raw+'\n// UNREVIEWED_EXTRA'),source+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforePanelShell(file,raw+raw));
 }
 const currentSource=beforeStoreWorkspaceDesign(file,source);
 if(file===storeWorkspaceDesignBaseline.file) {
  assert.equal(sha(source),storeWorkspaceDesignBaseline.current_sha256);
  assert.equal(sha(currentSource),storeWorkspaceDesignBaseline.previous_sha256);
  assert.equal(beforeStoreWorkspaceDesign(file,source+'\n// UNREVIEWED_EXTRA'),currentSource+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeStoreWorkspaceDesign(file,source+source));
  for(const {current} of storeWorkspaceDesignBaseline.changes) {
   assert.throws(()=>beforeStoreWorkspaceDesign(file,source.replace(current,'')));
  }
 }
 const withMemcachedUpgrade=beforeMemcachedUpgradeObservation(file,currentSource);
 if(file===memcachedUpgradeObservationBaseline.file) {
  assert.equal(sha(currentSource),memcachedUpgradeObservationBaseline.current_sha256);
  assert.equal(sha(withMemcachedUpgrade),memcachedUpgradeObservationBaseline.previous_sha256);
  assert.equal(beforeMemcachedUpgradeObservation(file,currentSource+'\n// UNREVIEWED_EXTRA'),withMemcachedUpgrade+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeMemcachedUpgradeObservation(file,currentSource+currentSource));
  for(const {current} of memcachedUpgradeObservationBaseline.changes) {
   assert.throws(()=>beforeMemcachedUpgradeObservation(file,currentSource.replace(current,'')));
  }
 }
 const withQueueBudget=beforeProgramQueueBudget(file,withMemcachedUpgrade);
 if(file===programQueueBudgetBaseline.file) {
  assert.equal(sha(withMemcachedUpgrade),programQueueBudgetBaseline.current_sha256);
  assert.equal(sha(withQueueBudget),programQueueBudgetBaseline.previous_sha256);
  assert.equal(beforeProgramQueueBudget(file,withMemcachedUpgrade+'\n// UNREVIEWED_EXTRA'),withQueueBudget+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeProgramQueueBudget(file,withMemcachedUpgrade+withMemcachedUpgrade));
  for(const {current} of programQueueBudgetBaseline.changes) {
   assert.throws(()=>beforeProgramQueueBudget(file,withMemcachedUpgrade.replace(current,'')));
  }
 }
 const withMySQLWorkspace=beforeMySQLStorageMove(file,withQueueBudget);
 const storageMove=mysqlStorageMoveBaseline[file];
 if(storageMove) {
  assert.equal(sha(withQueueBudget),storageMove.current_sha256);
  assert.equal(sha(withMySQLWorkspace),storageMove.previous_sha256);
  assert.equal(beforeMySQLStorageMove(file,withQueueBudget+'\n// UNREVIEWED_EXTRA'),withMySQLWorkspace+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeMySQLStorageMove(file,withQueueBudget+withQueueBudget));
  for(const {current} of storageMove.changes) {
   assert.notEqual(sha(beforeMySQLStorageMove(file,withQueueBudget.replace(current,''))),storageMove.previous_sha256);
  }
 }
 const withDockerWorkspace=beforeMySQLWorkspaceOpen(file,withMySQLWorkspace);
 if(file===mysqlWorkspaceOpenBaseline.file) {
  assert.equal(sha(withMySQLWorkspace),mysqlWorkspaceOpenBaseline.current_sha256);
  assert.equal(sha(withDockerWorkspace),mysqlWorkspaceOpenBaseline.previous_sha256);
  assert.equal(beforeMySQLWorkspaceOpen(file,withMySQLWorkspace+'\n// UNREVIEWED_EXTRA'),withDockerWorkspace+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeMySQLWorkspaceOpen(file,withMySQLWorkspace+withMySQLWorkspace));
  for(const {current} of mysqlWorkspaceOpenBaseline.changes) {
   assert.throws(()=>beforeMySQLWorkspaceOpen(file,withMySQLWorkspace.replace(current,'')));
  }
 }
 const withPhpWorkspace=beforeDockerWorkspaceOpen(file,withDockerWorkspace);
 if(file===dockerWorkspaceOpenBaseline.file) {
  assert.equal(sha(withDockerWorkspace),dockerWorkspaceOpenBaseline.current_sha256);
  assert.equal(sha(withPhpWorkspace),dockerWorkspaceOpenBaseline.previous_sha256);
  assert.equal(beforeDockerWorkspaceOpen(file,withDockerWorkspace+'\n// UNREVIEWED_EXTRA'),withPhpWorkspace+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeDockerWorkspaceOpen(file,withDockerWorkspace+withDockerWorkspace));
  for(const {current} of dockerWorkspaceOpenBaseline.changes) {
   assert.throws(()=>beforeDockerWorkspaceOpen(file,withDockerWorkspace.replace(current,'')));
  }
 }
 const observed=beforePhpWorkspaceOpen(file,withPhpWorkspace);
 if(file===phpWorkspaceOpenBaseline.file) {
  assert.equal(sha(withPhpWorkspace),phpWorkspaceOpenBaseline.current_sha256);
  assert.equal(sha(observed),phpWorkspaceOpenBaseline.previous_sha256);
  assert.equal(beforePhpWorkspaceOpen(file,withPhpWorkspace+'\n// UNREVIEWED_EXTRA'),observed+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforePhpWorkspaceOpen(file,withPhpWorkspace+withPhpWorkspace));
  for(const {current} of phpWorkspaceOpenBaseline.changes) {
   assert.throws(()=>beforePhpWorkspaceOpen(file,withPhpWorkspace.replace(current,'')));
  }
 }
 const managePrevious=beforeStoreNginxManage(file,observed);
 if(file===storeNginxManageBaseline.file) {
  assert.equal(sha(observed),storeNginxManageBaseline.current_sha256);
  assert.equal(sha(managePrevious),storeNginxManageBaseline.previous_sha256);
  assert.equal(beforeStoreNginxManage(file,observed+'\n// UNREVIEWED_EXTRA'),managePrevious+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeStoreNginxManage(file,observed+observed));
  for(const {current} of storeNginxManageBaseline.changes) {
   assert.throws(()=>beforeStoreNginxManage(file,observed.replace(current,'')));
  }
 }
 const badgePrevious=beforeRegistryHealthBadge(file,managePrevious);
 if(file===registryHealthBadgeBaseline.file) {
  assert.equal(sha(managePrevious),'e6b0fe674806c0bf7a1a8f614d8205ab315c25ce4003565f762ba6bcb54285a3');
  assert.equal(sha(badgePrevious),'77e1e312c769d566e833076bc03c8fb0d8a296e5dbfd7c31a9fa34bc991cabaa');
  assert.equal(beforeRegistryHealthBadge(file,managePrevious+'\n// UNREVIEWED_EXTRA'),badgePrevious+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeRegistryHealthBadge(file,managePrevious+managePrevious));
  for(const {current} of registryHealthBadgeBaseline.changes) {
   assert.throws(()=>beforeRegistryHealthBadge(file,managePrevious.replace(current,'')));
  }
 }
 const workspacePrevious=beforeWafWorkspace(file,badgePrevious);
 if(file===wafWorkspaceBaseline.file){
  assert.equal(sha(badgePrevious),wafWorkspaceBaseline.current_sha256);
  assert.equal(sha(workspacePrevious),wafWorkspaceBaseline.previous_sha256);
  assert.equal(beforeWafWorkspace(file,badgePrevious+'\n// UNREVIEWED_EXTRA'),workspacePrevious+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeWafWorkspace(file,badgePrevious+badgePrevious));
  for(const fragment of wafWorkspaceBaseline.changes){
   assert.throws(()=>beforeWafWorkspace(file,badgePrevious.replace(fragment.current,'')));
  }
 }
 const stoppedPrevious=beforeStoreComposeStopped(file,workspacePrevious);
 if(file===composeStoppedBaseline.file){
  assert.equal(sha(workspacePrevious),composeStoppedBaseline.current_sha256);
  assert.equal(sha(stoppedPrevious),composeStoppedBaseline.previous_sha256);
  assert.equal(beforeStoreComposeStopped(file,workspacePrevious+'\n// UNREVIEWED_EXTRA'),stoppedPrevious+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeStoreComposeStopped(file,workspacePrevious+workspacePrevious));
  for(const fragment of composeStoppedBaseline.changes){
   assert.throws(()=>beforeStoreComposeStopped(file,workspacePrevious.replace(fragment.current,'')));
  }
 }
 const dockerPrevious=beforeStoreDockerHostReview(file,stoppedPrevious);
 if(file===dockerHostReviewBaseline.file){
  assert.equal(sha(stoppedPrevious),dockerHostReviewBaseline.current_sha256);
  assert.equal(sha(dockerPrevious),dockerHostReviewBaseline.previous_sha256);
  assert.equal(beforeStoreDockerHostReview(file,stoppedPrevious+'\n// UNREVIEWED_EXTRA'),dockerPrevious+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeStoreDockerHostReview(file,stoppedPrevious+stoppedPrevious));
  for(const fragment of dockerHostReviewBaseline.changes){
   assert.throws(()=>beforeStoreDockerHostReview(file,stoppedPrevious.replace(fragment.current,'')));
  }
 }
 const prerequisitePrevious=beforeStoreModulePrerequisite(file,dockerPrevious);
 if(file===modulePrerequisiteBaseline.file){
  assert.equal(sha(dockerPrevious),modulePrerequisiteBaseline.current_sha256);
  assert.equal(sha(prerequisitePrevious),modulePrerequisiteBaseline.previous_sha256);
  assert.equal(beforeStoreModulePrerequisite(file,workspacePrevious+'\n// UNREVIEWED_EXTRA'),prerequisitePrevious+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeStoreModulePrerequisite(file,workspacePrevious+workspacePrevious));
 }
 const ingressPrevious=beforeStoreNginxIngress(file,prerequisitePrevious);
 if(file===nginxIngressBaseline.file){
  assert.equal(sha(prerequisitePrevious),nginxIngressBaseline.current_sha256);
  assert.equal(sha(ingressPrevious),nginxIngressBaseline.previous_sha256);
  assert.equal(beforeStoreNginxIngress(file,prerequisitePrevious+'\n// UNREVIEWED_EXTRA'),ingressPrevious+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeStoreNginxIngress(file,prerequisitePrevious+prerequisitePrevious));
  for(const fragment of nginxIngressBaseline.changes){
   assert.throws(()=>beforeStoreNginxIngress(file,prerequisitePrevious.replace(fragment.current,'')));
  }
 }
 const noticePrevious=beforeStoreComposeNotice(file,ingressPrevious);
 if(file===composeNoticeBaseline.file){
  assert.equal(sha(ingressPrevious),composeNoticeBaseline.current_sha256);
  assert.equal(sha(noticePrevious),composeNoticeBaseline.previous_sha256);
  assert.equal(beforeStoreComposeNotice(file,ingressPrevious+'\n// UNREVIEWED_EXTRA'),noticePrevious+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeStoreComposeNotice(file,ingressPrevious+ingressPrevious));
  for(const fragment of composeNoticeBaseline.changes){
   assert.throws(()=>beforeStoreComposeNotice(file,ingressPrevious.replace(fragment.current,'')));
  }
 }
 const composePrevious=beforeStoreComposeReadiness(file,noticePrevious);
 if(file===composeReadinessBaseline.file){
  assert.equal(sha(noticePrevious),composeReadinessBaseline.current_sha256);
  assert.equal(sha(composePrevious),composeReadinessBaseline.previous_sha256);
  assert.equal(beforeStoreComposeReadiness(file,noticePrevious+'\n// UNREVIEWED_EXTRA'),composePrevious+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeStoreComposeReadiness(file,noticePrevious+noticePrevious));
  for(const fragment of composeReadinessBaseline.changes){
   assert.throws(()=>beforeStoreComposeReadiness(file,noticePrevious.replace(fragment.current,'')));
  }
 }
 const previous=beforePHPNovemberRelease(file,composePrevious);
 const patch = phpNovemberBaseline[file];
 if (patch) {
  assert.equal(sha(composePrevious), patch.current_sha256);
  assert.equal(sha(previous), patch.previous_sha256);
  assert.equal(beforePHPNovemberRelease(file, composePrevious + '\n// UNREVIEWED_EXTRA'), previous + '\n// UNREVIEWED_EXTRA');
  assert.throws(() => beforePHPNovemberRelease(file, composePrevious + composePrevious));
 }
 const current=file==='web/src/App.vue'?beforeLocalStoreApp(previous):previous;
 assert.equal(sha(current),plan.combined_sha256);
 const historical=reverseIntegration(file,current);assert.equal(sha(historical),plan.historical_sha256);
 assert.equal(reverseIntegration(file,current+'\n// UNREVIEWED_EXTRA'),historical+'\n// UNREVIEWED_EXTRA');
 if(plan.hunks.length) assert.throws(()=>reverseIntegration(file,current+current)); else assert.equal(reverseIntegration(file,current+current),current+current);
 for(const h of plan.hunks){assert.throws(()=>reverseIntegration(file,current.replace(h.combined,'')));assert.throws(()=>reverseIntegration(file,current.replace(h.combined,h.combined.slice(0,Math.floor(h.combined.length/2))+'\0'+h.combined.slice(Math.floor(h.combined.length/2)))));}
});
test('merged builder keeps every original mandatory gate and the new actual transport gate, portable commands and source-bound guard compilation',()=>{
 const file='packaging/build-release.sh',current=readFileSync(new URL('../'+file,import.meta.url),'utf8'),old=reverseIntegration(file,current);
 const gates=s=>[...s.matchAll(/scripts\/(test-[a-z0-9-]+\.mjs)/g)].map(m=>m[1]);
 const earlier=gates(old),actual=gates(current);for(const name of new Set(earlier))assert.equal(actual.filter(x=>x===name).length,1,name);
 for(const name of ['test-integrated-shared-api.mjs','test-integrated-baseline.mjs'])assert.equal(actual.filter(x=>x===name).length,1);
 assert(current.includes('NODE_BIN="$(command -v node)"'));assert(!current.includes('/opt/homebrew/bin/node'));
 assert(current.includes('go test ./... -timeout=30m'));
 for(const name of ['panel','panel-executor','panel-start-guard'])assert(current.includes('-buildvcs=false -ldflags=')&&current.includes('/bin/'+name+'"'));
 for(const name of ['upgrade-release.py','update-dependencies.py','recovery-guard.py','install-updater.py','fresh-install.py','native-build-directories.py','backup-directories.py'])assert(current.includes(name),name);
});
