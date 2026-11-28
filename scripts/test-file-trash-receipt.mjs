import test from 'node:test';
import assert from 'node:assert/strict';
import {readTrashPage,checkedTrashMutation,validRestorePath} from '../web/src/fileTrashReceipt.ts';
const row={id:'a'.repeat(32),path:'目录/notes.txt',kind:'file',reason:'delete',deleted_at:'2026-11-27T08:00:00Z',mode:'0644'};
test('original delete receipt binds exact original path/kind and retained delete reason',()=>{
 assert.doesNotThrow(()=>checkedTrashMutation(row,'trash',row));
 for(const changed of [{path:'other.txt'},{kind:'directory'},{reason:'edit'}])assert.throws(()=>checkedTrashMutation({...row,...changed},'trash',row));
});
test('restored deleted entries and purged entries require an affirmative reply',()=>{
 for(const action of ['restore','purge']){
  assert.doesNotThrow(()=>checkedTrashMutation({ok:true},action,row,'new.txt'));
  for(const value of [null,{},true,[],{ok:false},{ok:'true'}])assert.throws(()=>checkedTrashMutation(value,action,row,'new.txt'));
 }
});
test('edit-copy restore follows actual upload reply with target bytes and digest',()=>{
 const good={path:'restored.txt',bytes:0,sha256:'f'.repeat(64)},original={...row,reason:'edit'};
 assert.doesNotThrow(()=>checkedTrashMutation(good,'restore',original,'restored.txt'));
 for(const value of [{ok:true},{...good,path:'other.txt'},{...good,bytes:-1},{...good,bytes:'0'},{...good,bytes:1.5},{...good,bytes:512*1024*1024+1},{...good,sha256:'F'.repeat(64)}])assert.throws(()=>checkedTrashMutation(value,'restore',original,'restored.txt'));
});
test('valid directory/link/special and historical edit metadata remain readable',()=>{
 for(const kind of ['file','directory','link','special']) assert.equal(readTrashPage({entries:[{...row,kind}],total:1,page:1},1).entries[0].kind,kind);
 assert.equal(readTrashPage({entries:[{...row,reason:'edit'}],total:1,page:1},1).entries[0].reason,'edit');
});
test('empty Go null and clamped final page use the original requested page contract',()=>{
 assert.deepEqual(readTrashPage({entries:null,total:0,page:1},1),{entries:[],total:0,page:1});
 assert.deepEqual(readTrashPage({entries:[row],total:21,page:2},99),{entries:[row],total:21,page:2});
 assert.throws(()=>readTrashPage({entries:[row],total:21,page:1},2));
});
for(const [name,value] of [
 ['null body',null],['array',[]],['missing entries',{total:0,page:1}],['wrong entries',{entries:{},total:0,page:1}],
 ['negative count',{entries:[],total:-1,page:1}],['excessive count',{entries:[],total:2001,page:1}],['string count',{entries:[],total:'0',page:1}],
 ['duplicate IDs',{entries:[row,row],total:2,page:1}],['wrong page',{entries:[row],total:21,page:3}],['too many records',{entries:Array.from({length:21},(_,i)=>({...row,id:i.toString(16).padStart(32,'0')})),total:21,page:1}],
 ['bad ID',{entries:[{...row,id:'BAD'}],total:1,page:1}],['array-coerced ID',{entries:[{...row,id:[row.id]}],total:1,page:1}],['escaping original path',{entries:[{...row,path:'../notes.txt'}],total:1,page:1}],
 ['unknown kind',{entries:[{...row,kind:'device'}],total:1,page:1}],['unknown reason',{entries:[{...row,reason:'trash'}],total:1,page:1}],
 ['malformed mode',{entries:[{...row,mode:'rwxrwxrwx'}],total:1,page:1}],['malformed date',{entries:[{...row,deleted_at:'today'}],total:1,page:1}],
])test('rejects '+name,()=>assert.throws(()=>readTrashPage(value,1)));
test('relative UTF8 paths match server path constraints; surrogate and byte limits rejected',()=>{
 for(const p of ['x','目录/恢复🙂.txt','x'.repeat(1024)])assert.equal(validRestorePath(p),true,p);
 for(const p of ['',null,'/x','a//b','a/../b','a/./b','a/','a\\b','.panel-private/x','a/.panel-trash','x\0','x\x7f','\ud800','中'.repeat(342)])assert.equal(validRestorePath(p),false,String(p));
});
