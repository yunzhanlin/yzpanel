import test from 'node:test';import assert from 'node:assert/strict';import {readFileSync} from 'node:fs';import {createHash} from 'node:crypto';
import {reverseIntegration} from './integration-baseline.mjs';
import {beforeLocalStoreApp} from './local-store-baseline.mjs';
import {beforePHPNovemberRelease,phpNovemberBaseline} from './php-november-baseline.mjs';
const record=JSON.parse(readFileSync(new URL('./integration-baseline-hunks.json',import.meta.url),'utf8'));
const sha=s=>createHash('sha256').update(s).digest('hex');
for(const [file,plan] of Object.entries(record.files))test('exact integrated source reverse preserves prior full pin and rejects altered hunks: '+file,()=>{
 const observed=readFileSync(new URL('../'+file,import.meta.url),'utf8');
 const previous = beforePHPNovemberRelease(file, observed);
 const patch = phpNovemberBaseline[file];
 if (patch) {
  assert.equal(sha(observed), patch.current_sha256);
  assert.equal(sha(previous), patch.previous_sha256);
  assert.equal(beforePHPNovemberRelease(file, observed + '\n// UNREVIEWED_EXTRA'), previous + '\n// UNREVIEWED_EXTRA');
  assert.throws(() => beforePHPNovemberRelease(file, observed + observed));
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
