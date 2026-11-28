import test from 'node:test';
import assert from 'node:assert/strict';
import {checkedCloudFile,checkedCreatedShare,checkedShareHistory} from '../web/src/fileDeliveryReceipt.ts';
const file={site:'a'.repeat(32),path:'assets/说明 #?.txt',name:'说明 #?.txt',bytes:11};
const token='A'.repeat(43),share={id:'b'.repeat(32),site_id:file.site,path:file.path,name:file.name,bytes:11,sha256:'c'.repeat(64),created_at:'2026-11-27T08:00:00Z',expires_at:1795852800,revoked_at:0,downloads:0};
const link={share,url_path:'/share/'+token,public_url:'http://127.0.0.1:19138/share/'+token};
const remote={base_url:'https://dav.example.test/prefix/'};
const cloud={remote_path:'https://dav.example.test/prefix/files/'+file.site+'/'+file.path.split('/').map(encodeURIComponent).join('/'),bytes:11,sha256:'d'.repeat(64)};
test('cloud receipt binds decoded Unicode path, original site, byte count and digest',()=>{
 assert.deepEqual(checkedCloudFile(cloud,file,remote),cloud);
 assert.equal(checkedCloudFile({...cloud,bytes:0},{...file,bytes:0},remote).bytes,0);
});
for(const [name,change] of [
 ['other site',v=>v.remote_path=v.remote_path.replace(file.site,'e'.repeat(32))],
 ['other file',v=>v.remote_path='https://dav.example.test/files/'+file.site+'/other.txt'],
 ['wrong bytes',v=>v.bytes=12],['string bytes',v=>v.bytes='11'],['missing digest',v=>delete v.sha256],
 ['bad digest',v=>v.sha256='BAD'],['unsafe scheme',v=>v.remote_path='file:///files/'+file.site+'/'+encodeURIComponent(file.path)],
 ['URL credentials',v=>v.remote_path=v.remote_path.replace('https://','https://user:pass@')],
 ['malformed encoding',v=>v.remote_path='https://dav.example.test/files/'+file.site+'/%zz'],
])test('cloud rejects '+name,()=>{const v=structuredClone(cloud);change(v);assert.throws(()=>checkedCloudFile(v,file,remote));});
test('created share binds original snapshot and exact token across both URLs',()=>{
 assert.equal(checkedCreatedShare(link,file).url_path,link.url_path);
 assert.equal(checkedCreatedShare({...link,public_url:'https://panel.example.test/share/'+token},file).share.id,share.id);
});
for(const [name,change] of [
 ['other site',v=>v.share.site_id='e'.repeat(32)],['other path',v=>v.share.path='other.txt'],
 ['other name',v=>v.share.name='other.txt'],['wrong byte count',v=>v.share.bytes=10],
 ['invalid digest',v=>v.share.sha256='x'.repeat(64)],['revoked snapshot',v=>v.share.revoked_at=1],
 ['missing snapshot',v=>delete v.share],['wrong ID',v=>v.share.id='../bad'],['invalid timestamp',v=>v.share.created_at='unknown'],
 ['invalid token',v=>v.url_path='/share/short'],['other public token',v=>v.public_url='https://panel.example.test/share/'+'B'.repeat(43)],
 ['query link',v=>v.public_url+='?other=1'],['URL credentials',v=>v.public_url=v.public_url.replace('http://','http://user:pass@')],
 ['script URL',v=>v.public_url='javascript:alert(1)'],
])test('share rejects '+name,()=>{const v=structuredClone(link);change(v);assert.throws(()=>checkedCreatedShare(v,file));});
test('history accepts an empty Go JSON list and validates each original site independently',()=>{
 assert.deepEqual(checkedShareHistory(null,file.site),[]);assert.deepEqual(checkedShareHistory([],file.site),[]);
 assert.equal(checkedShareHistory([share],file.site)[0].id,share.id);
 assert.throws(()=>checkedShareHistory([share,{...share,site_id:'e'.repeat(32)}],file.site));
 for(const value of [{},'[]',undefined])assert.throws(()=>checkedShareHistory(value,file.site));
});

test('cloud rejects a changed configured remote origin and prefix',()=>{
 assert.throws(()=>checkedCloudFile(cloud,file,{base_url:'https://other.example.test/prefix/'}));
 assert.throws(()=>checkedCloudFile(cloud,file,{base_url:remote.base_url,path_prefix:'other'}));
});
test('cloud receipt follows the configured base and prefix with Go path-join semantics',()=>{
 const target={base_url:'https://dav.example.test/base//',path_prefix:'/daily/'};
 const result={...cloud,remote_path:'https://dav.example.test/base/daily/files/'+file.site+'/'+file.path.split('/').map(encodeURIComponent).join('/')};
 assert.equal(checkedCloudFile(result,file,target).remote_path,result.remote_path);
});
