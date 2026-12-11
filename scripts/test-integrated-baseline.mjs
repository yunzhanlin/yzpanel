import test from 'node:test';import assert from 'node:assert/strict';import {readFileSync} from 'node:fs';import {createHash} from 'node:crypto';
import {beforeTelemetryReleaseBuild,telemetryReleaseBuildBaseline,beforePanelShellOptimization,panelShellOptimizationBaseline,beforeWafWorkspace,wafWorkspaceBaseline,beforeStoreComposeReadiness,composeReadinessBaseline,beforeStoreComposeNotice,composeNoticeBaseline,beforeStoreNginxIngress,nginxIngressBaseline,beforeStoreModulePrerequisite,modulePrerequisiteBaseline,beforeStoreDockerHostReview,dockerHostReviewBaseline,beforeStoreComposeStopped,composeStoppedBaseline,reverseIntegration} from './integration-baseline.mjs';
import {beforeLocalStoreApp} from './local-store-baseline.mjs';
import {beforePHPNovemberRelease,phpNovemberBaseline} from './php-november-baseline.mjs';
const record=JSON.parse(readFileSync(new URL('./integration-baseline-hunks.json',import.meta.url),'utf8'));
const sha=s=>createHash('sha256').update(s).digest('hex');
for(const [file,plan] of Object.entries(record.files))test('exact integrated source reverse preserves prior full pin and rejects altered hunks: '+file,()=>{
 const observed=readFileSync(new URL('../'+file,import.meta.url),'utf8');
 const telemetryPrevious = beforeTelemetryReleaseBuild(file, observed);
 if (file === telemetryReleaseBuildBaseline.file) {
  assert.equal(sha(observed), telemetryReleaseBuildBaseline.current_sha256);
  assert.equal(sha(telemetryPrevious), telemetryReleaseBuildBaseline.previous_sha256);
  assert.throws(() => beforeTelemetryReleaseBuild(file, observed + observed));
  for (const fragment of telemetryReleaseBuildBaseline.changes) {
   assert.throws(() => beforeTelemetryReleaseBuild(file, observed.replace(fragment.current, '')));
  }
 }
 const shellPrevious = beforePanelShellOptimization(file, telemetryPrevious);
 if (file === panelShellOptimizationBaseline.file) {
  assert.equal(sha(observed), panelShellOptimizationBaseline.current_sha256);
  assert.equal(sha(shellPrevious), panelShellOptimizationBaseline.previous_sha256);
  assert.equal(beforePanelShellOptimization(file, observed + '\n// UNREVIEWED_EXTRA'), shellPrevious + '\n// UNREVIEWED_EXTRA');
  assert.throws(() => beforePanelShellOptimization(file, observed + observed));
  for (const fragment of panelShellOptimizationBaseline.changes) {
   assert.throws(() => beforePanelShellOptimization(file, observed.replace(fragment.current, '')));
  }
 }
 const workspacePrevious=beforeWafWorkspace(file,shellPrevious);
 if(file===wafWorkspaceBaseline.file){
  assert.equal(sha(shellPrevious),wafWorkspaceBaseline.current_sha256);
  assert.equal(sha(workspacePrevious),wafWorkspaceBaseline.previous_sha256);
  assert.equal(beforeWafWorkspace(file,shellPrevious+'\n// UNREVIEWED_EXTRA'),workspacePrevious+'\n// UNREVIEWED_EXTRA');
  assert.throws(()=>beforeWafWorkspace(file,shellPrevious+shellPrevious));
  for(const fragment of wafWorkspaceBaseline.changes){
   assert.throws(()=>beforeWafWorkspace(file,shellPrevious.replace(fragment.current,'')));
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
