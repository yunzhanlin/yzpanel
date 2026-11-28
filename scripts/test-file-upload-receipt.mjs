import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileUploadReceipt} from '../web/src/fileUploadReceipt.ts';
const valid={path:'assets/中文.txt',bytes:13,sha256:'a'.repeat(64)};
test('receipt binds the complete original path, exact byte count and SHA256',()=>{
 assert.deepEqual(readFileUploadReceipt(JSON.stringify(valid),valid.path,13),valid);
 assert.deepEqual(readFileUploadReceipt(JSON.stringify({...valid,bytes:0}),valid.path,0),{...valid,bytes:0});
});
for (const [name,value] of [
 ['missing path',{bytes:13,sha256:valid.sha256}],['other path',{...valid,path:'other.txt'}],
 ['string size',{...valid,bytes:'13'}],['wrong size',{...valid,bytes:14}],['negative size',{...valid,bytes:-1}],
 ['fractional size',{...valid,bytes:13.5}],['unsafe size',{...valid,bytes:Number.MAX_SAFE_INTEGER+1}],
 ['missing digest',{path:valid.path,bytes:13}],['wrong digest type',{...valid,sha256:123}],
 ['short digest',{...valid,sha256:'a'.repeat(63)}],['nonhex digest',{...valid,sha256:'z'.repeat(64)}],
 ['uppercase digest',{...valid,sha256:'A'.repeat(64)}],['null',null],['array',[valid]],['scalar',true],
]) test('rejects '+name,()=>assert.throws(()=>readFileUploadReceipt(JSON.stringify(value),valid.path,13),/未确认/));
test('truncated, empty, HTML and oversized HTTP200 bodies never count as saved',()=>{
 for(const body of ['', '{', '<html>502</html>', JSON.stringify(valid)+'\n{}',' '.repeat(16385)])assert.throws(()=>readFileUploadReceipt(body,valid.path,13));
});
test('invalid expected size is rejected before accepting any receipt',()=>{
 for(const size of [-1,13.5,Number.MAX_SAFE_INTEGER+1,NaN,Infinity])assert.throws(()=>readFileUploadReceipt(JSON.stringify(valid),valid.path,size));
});
