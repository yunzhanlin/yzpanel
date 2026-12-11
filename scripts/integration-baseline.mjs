// Source-only exact reverse patches keep every historical whole-file pin.
// Unknown edits outside a hunk survive for the original digest check; missing,
// duplicate or changed hunk bytes fail. Production/build inputs are untouched.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {beforeLocalStoreApp} from './local-store-baseline.mjs';
import {beforePHPNovemberRelease} from './php-november-baseline.mjs';
const bytes=readFileSync(new URL('./integration-baseline-hunks.json',import.meta.url));
assert.equal(createHash('sha256').update(bytes).digest('hex'),"6aa2288fc12332e83062418a9fb8df4f5db4a1a54fd76e9a4d4071e3f0199ff7");
const data=JSON.parse(bytes);assert.equal(data.format,1);
export const composeReadinessBaseline=JSON.parse(readFileSync(new URL('./compose-readiness-baseline.json',import.meta.url),'utf8'));
export const composeNoticeBaseline=JSON.parse(readFileSync(new URL('./store-compose-notice-baseline.json',import.meta.url),'utf8'));
function beforeExactStoreChange(file,text,proof) {
 if(file!==proof.file || !proof.changes.some(({current})=>text.includes(current)))return text;
 for(const {current,previous} of proof.changes){
  assert.equal(text.split(current).length,2,'missing, changed or duplicated store fragment: '+file);
  text=text.replace(current,()=>previous);
 }
 return text;
}
const telemetryBuildProofBytes = readFileSync(new URL('./telemetry-release-build-baseline.json', import.meta.url));
assert.equal(createHash('sha256').update(telemetryBuildProofBytes).digest('hex'), "28ad260e4d444e2e5ec2fc76360fe5187290719d4e8b4ac167bad6d13b2136ea");
export const telemetryReleaseBuildBaseline = JSON.parse(telemetryBuildProofBytes);
export function beforeTelemetryReleaseBuild(file, text) {
 return beforeExactStoreChange(file, text, telemetryReleaseBuildBaseline);
}
const panelShellProofBytes = readFileSync(new URL('./panel-shell-optimization-baseline.json', import.meta.url));
assert.equal(createHash('sha256').update(panelShellProofBytes).digest('hex'), "5c1a58a053d195c05b66a430280e551d7f6ed2a805e696e9bfe4d2dc2c81f22f");
export const panelShellOptimizationBaseline = JSON.parse(panelShellProofBytes);
export function beforePanelShellOptimization(file, text) {
 return beforeExactStoreChange(file, text, panelShellOptimizationBaseline);
}
export function beforeStoreComposeReadiness(file,text) {
 return beforeExactStoreChange(file,text,composeReadinessBaseline);
}
export function beforeStoreComposeNotice(file,text) {
 return beforeExactStoreChange(file,text,composeNoticeBaseline);
}
export const nginxIngressBaseline=JSON.parse(readFileSync(new URL('./store-nginx-ingress-baseline.json',import.meta.url),'utf8'));
export function beforeStoreNginxIngress(file,text) {
 return beforeExactStoreChange(file,text,nginxIngressBaseline);
}
export const modulePrerequisiteBaseline=JSON.parse(readFileSync(new URL('./store-module-prerequisite-baseline.json',import.meta.url),'utf8'));
export const dockerHostReviewBaseline=JSON.parse(readFileSync(new URL('./store-docker-host-review-baseline.json',import.meta.url),'utf8'));
export function beforeStoreDockerHostReview(file,text) {
 return beforeExactStoreChange(file,text,dockerHostReviewBaseline);
}
export const composeStoppedBaseline=JSON.parse(readFileSync(new URL('./store-compose-stopped-baseline.json',import.meta.url),'utf8'));
export const wafWorkspaceBaseline=JSON.parse(readFileSync(new URL('./waf-workspace-baseline.json',import.meta.url),'utf8'));
export function beforeWafWorkspace(file,text) {
 return beforeExactStoreChange(file,text,wafWorkspaceBaseline);
}
export function beforeStoreComposeStopped(file,text) {
 return beforeExactStoreChange(file,text,composeStoppedBaseline);
}
export function beforeStoreModulePrerequisite(file,text) {
 return beforeExactStoreChange(file,beforeStoreDockerHostReview(file,beforeStoreComposeStopped(file,text)),modulePrerequisiteBaseline);
}
export function reverseIntegration(file,text) {
 text=beforeTelemetryReleaseBuild(file,text);
 text=beforePanelShellOptimization(file,text);
 text=beforeWafWorkspace(file,text);
 text=beforeStoreModulePrerequisite(file,text);
 text=beforeStoreNginxIngress(file,text);
 text=beforeStoreComposeNotice(file,text);
 text=beforeStoreComposeReadiness(file,text);
 text=beforePHPNovemberRelease(file,text);
 if(file==='web/src/App.vue')text=beforeLocalStoreApp(text);
 // Historical tests spell the same immutable Node executable as an absolute
 // macOS path. Recognize that presentation only while the actual portable
 // declaration remains; exact reverse hunks still reject every missing gate.
 if(file==='packaging/build-release.sh' && text.includes('NODE_BIN="$(command -v node)"')) text=text.replaceAll('/opt/homebrew/bin/node','"$NODE_BIN"').replaceAll('/opt/homebrew/bin/npm','"$NPM_BIN"');
 const plan=data.files[file];assert(plan,'unknown integration baseline file');
 if(plan.combined_commands) for(const command of plan.combined_commands) assert.equal(text.split(command).length,2,'missing, changed or duplicated actual build command');
 assert.equal(typeof text,'string');
 for(const hunk of plan.hunks){
  assert(hunk.combined && hunk.historical && hunk.combined!==hunk.historical);
  assert.equal(text.split(hunk.combined).length,2,'missing, changed or duplicated integrated source hunk: '+file);
  text=text.replace(hunk.combined,()=>hunk.historical);
 }
 return text;
}
