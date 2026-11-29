import test from 'node:test';
import assert from 'node:assert/strict';
import { diagnosisFileScan } from '../web/src/siteDiagnosisFileScan.ts';
const finding = {path:'.env',description:'环境配置位于公开目录',rule:'environment_file',severity:'high'};
test('real empty file-check schema reports bounded clean sampling',()=>{
 const out=diagnosisFileScan({site_id:'',domain:'',status:'safe',findings:[]});
 assert.equal(out.state,'safe');assert.deepEqual(out.findings,[]);assert.match(out.detail,/有界抽查/);
});
test('confirmed file clues preserve their actual path, severity and description',()=>{
 const out=diagnosisFileScan({status:'attention',findings:[finding]});assert.equal(out.state,'attention');assert.deepEqual(out.findings,[finding]);
});
test('partial coverage remains explicit with or without confirmed clues',()=>{
 for(const findings of [[],[finding]]){const out=diagnosisFileScan({status:'partial',findings});assert.equal(out.state,'partial');assert.equal(out.findings.length,findings.length);}
});
test('failed read cannot reuse a safe-looking nested record as success',()=>{
 assert.equal(diagnosisFileScan({status:'safe',findings:[]},true).state,'failed');
});
test('missing, contradictory or oversized evidence never becomes a zero-risk result',()=>{
 for(const v of [null,{},[],{status:'safe'},{status:'safe',findings:[finding]},{status:'attention',findings:[]},{status:'future',findings:[]},{status:'attention',findings:Array(21).fill(finding)}])assert.equal(diagnosisFileScan(v).state,'unknown');
});
test('malformed nested findings do not get stringified or silently dropped',()=>{
 for(const bad of [null,{}, {...finding,path:{}},{...finding,severity:'critical'}, {...finding,description:'x'.repeat(2049)}])assert.equal(diagnosisFileScan({status:'attention',findings:[finding,bad]}).state,'unknown');
});
test('filenames that contain markup remain literal data for the Vue text cells',()=>{
 const item={...finding,path:'<img src=x onerror=alert(1)>',description:'<script>do not execute</script>'};assert.deepEqual(diagnosisFileScan({status:'attention',findings:[item]}).findings,[item]);
});
