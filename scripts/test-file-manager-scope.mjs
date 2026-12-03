// Current combined component, including original-file receipts and full global
// authority. Fixtures exercise the real Vue watchers and callback bodies.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import ts from '../web/node_modules/typescript/lib/typescript.js';
import {ref,reactive,computed,watch,effectScope} from '../web/node_modules/vue/index.mjs';
import {validAccessPlan,menuPermissionIDs} from '../web/src/menuPermissions.ts';
import {checkedCloudFile,checkedCreatedShare,checkedShareHistory} from '../web/src/fileDeliveryReceipt.ts';
const component=readFileSync(new URL('../web/src/FileManager.vue',import.meta.url),'utf8');
const body=component.split('<script setup lang="ts">')[1].split('</script>')[0];
const ast=ts.createSourceFile('FileManager.ts',body,ts.ScriptTarget.Latest,true,ts.ScriptKind.TS);
const authority=['canWriteSite','canReadDisk','canUseSharedInfrastructure'];
const selected=ast.statements.filter(n=>ts.isVariableStatement(n)&&n.declarationList.declarations.some(d=>authority.includes(d.name.getText(ast))));
assert.equal(selected.length,authority.length);
const start=body.indexOf('const shareOpen ='),end=body.indexOf('const uploadInput =',start);assert(start>0&&end>start);
const js=ts.transpileModule(selected.map(n=>n.getText(ast)).join('\n')+'\n'+body.slice(start,end),{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
const names=['openFileShare','createFileShare','loadFileShares','revokeFileShare','confirmRevokeFileShare','openMailConfig','saveMailConfig','sendShareMail','openFileCloud','uploadFileCloud','resetFileDelivery'];
const refs=['shareOpen','shareOrigin','shareBusy','shareError','shareURL','shareURLPath','shareList','shareRevokeOpen','mailSettings','mailConfigOpen','mailConfigLoading','mailDraft','mailBusy','mailError','mailRecipient','cloudOpen','cloudOrigin','cloudRemoteID','cloudBusy','cloudError','cloudResult','cloudRemotes'];
const site='a'.repeat(32),other='b'.repeat(32),remoteID='c'.repeat(32),shareID='d'.repeat(32);
const entry={kind:'file',name:'说明.txt',path:'assets/说明.txt',size:4};
const remote={id:remoteID,name:'fixture',base_url:'https://storage.example.test/base/',enabled:true};
const share={id:shareID,site_id:site,path:entry.path,name:entry.name,bytes:4,sha256:'e'.repeat(64),created_at:'2026-11-27T08:00:00Z',expires_at:1795852800,revoked_at:0,downloads:0};
const link={share,url_path:'/share/'+'A'.repeat(43),public_url:'https://panel.example/share/'+'A'.repeat(43)};
const cloud={remote_path:'https://storage.example.test/base/files/'+site+'/'+entry.path.split('/').map(encodeURIComponent).join('/'),bytes:4,sha256:'e'.repeat(64)};
const defer=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b});return{promise,resolve,reject}};
function fixture(api){
 const calls=[],messages=[],scope=effectScope();
 const b={ref,computed,watch,validAccessPlan,menuPermissionIDs,checkedCloudFile,checkedCreatedShare,checkedShareHistory,
  props:reactive({csrf:'fixture-session',access:{role:'admin',menu_ids:[...menuPermissionIDs]},api:(...args)=>{calls.push(args);return api(...args)}}),
  siteID:ref(site),systemMode:ref(false),available:ref([{id:site,name:'original',domain:'original.example'},{id:other,name:'other',domain:'other.example'}]),fileManagerDisposed:false,
  ElMessage:Object.fromEntries(['success','info','warning'].map(k=>[k,v=>messages.push([k,v])]))};
 const view=scope.run(()=>new Function('b','with(b){'+js+';return {'+[...names,...refs].join(',')+'};}')(b));
 return{b,view,calls,messages,close(){b.fileManagerDisposed=true;view.resetFileDelivery();scope.stop()}};
}
async function readyCloud(f){await f.view.openFileCloud(entry);assert.equal(f.view.cloudRemoteID.value,remoteID)}
test('site operator can share files without querying global SMTP or WebDAV',async()=>{
 const f=fixture(async path=>{assert.equal(path,'/sites/'+site+'/files/shares');return []});try{
  f.b.props.access={role:'operator',menu_ids:['files']};await f.view.openFileShare(entry);assert(f.view.shareOpen.value);assert.equal(f.view.shareError.value,'');assert.equal(f.calls.length,1);
  await f.view.openFileCloud(entry);await f.view.openMailConfig();await f.view.sendShareMail();assert.equal(f.calls.length,1);
 }finally{f.close()}
});
test('restricted or malformed administrator cannot query global profiles',async()=>{
 for(const access of [{role:'admin',menu_ids:['files']},{role:'admin',menu_ids:Array(12).fill('files')},{role:'viewer',menu_ids:['files']},null]){
  const f=fixture(()=>assert.fail('global profile requested'));try{f.b.props.access=access;await f.view.openFileCloud(entry);await f.view.openMailConfig();assert.equal(f.calls.length,0)}finally{f.close()}
 }
});
test('late cloud list and SMTP replies are discarded after account or access replacement',async()=>{
 for(const change of [f=>{f.b.props.csrf='new-session'},f=>{f.b.props.access={role:'admin',menu_ids:['files']}}]){
  const d=defer(),f=fixture(()=>d.promise);try{const p=f.view.openFileCloud(entry);f.view.mailDraft.value.password='fixture-only';change(f);d.resolve({remotes:[remote]});await p;assert(!f.view.cloudOpen.value);assert.deepEqual(f.view.cloudRemotes.value,[]);assert.equal(f.view.mailDraft.value.password,'');assert.equal(f.calls.length,1)}finally{f.close()}
  const e=defer(),g=fixture(()=>e.promise);try{const p=g.view.openMailConfig();change(g);e.resolve({host:'old-private',port:587,mode:'starttls',username:'old',from:'old@example.test',enabled:true});await p;assert.equal(g.view.mailSettings.value,null);assert(!g.view.mailConfigOpen.value)}finally{g.close()}
 }
});
test('changing selected directory retains explicit original file target without adopting another site',async()=>{
 const d=defer(),f=fixture(async(path,method)=>method==='POST'?d.promise:{remotes:[remote]});try{
  await readyCloud(f);const p=f.view.uploadFileCloud();f.b.siteID.value=other;d.resolve(cloud);await p;
  assert.equal(f.calls[1][0],'/sites/'+site+'/files/cloud-upload');assert.equal(f.calls[1][2].path,entry.path);assert.deepEqual(f.view.cloudResult.value,cloud);assert.equal(f.view.cloudOrigin.value.site,site);
 }finally{f.close()}
});
test('revoked original site or unmount cannot publish a late upload receipt or success',async()=>{
 for(const change of [f=>{f.b.available.value=[{id:other}]},f=>f.close()]){
  const d=defer(),f=fixture(async(path,method)=>method==='POST'?d.promise:{remotes:[remote]});try{await readyCloud(f);const p=f.view.uploadFileCloud();change(f);d.resolve(cloud);await p;assert.equal(f.view.cloudResult.value,null);assert(!f.messages.some(([k])=>k==='success'));assert.equal(f.calls.length,2)}finally{f.close()}
 }
});
test('current upload validates original byte count, path, remote and digest before success',async()=>{
 for(const result of [cloud,{...cloud,bytes:5},{...cloud,remote_path:cloud.remote_path.replace(site,other)},{...cloud,sha256:'invalid'}]){
  const f=fixture(async(path,method)=>method==='POST'?result:{remotes:[remote]});try{await readyCloud(f);await f.view.uploadFileCloud();assert.equal(Boolean(f.view.cloudResult.value),result===cloud);assert.equal(f.messages.some(([k])=>k==='success'),result===cloud);assert.equal(f.calls.length,2)}finally{f.close()}
 }
});
test('share creation retains the validated original receipt even if subsequent history read fails',async()=>{
 let history=0;const f=fixture(async(path,method)=>path==='/mail/smtp'?{enabled:false}:method==='POST'?link:++history===1?[]:Promise.reject(Error('history unavailable')));try{
  await f.view.openFileShare(entry);await f.view.createFileShare();assert.equal(f.view.shareURL.value,link.public_url);assert.equal(f.view.shareURLPath.value,link.url_path);assert.equal(f.calls.filter(x=>x[1]==='POST').length,1);assert(!f.view.shareBusy.value);
 }finally{f.close()}
});
test('account change cannot publish old share bearer URL or issue a replacement-account history read',async()=>{
 const d=defer(),f=fixture(async(path,method)=>path==='/mail/smtp'?{enabled:false}:method==='POST'?d.promise:[]);try{
  await f.view.openFileShare(entry);const p=f.view.createFileShare();const count=f.calls.length;f.b.props.csrf='replacement';d.resolve(link);await p;
  assert.equal(f.view.shareURL.value,'');assert.deepEqual(f.view.shareList.value,[]);assert.equal(f.calls.length,count);assert(!f.messages.some(([k])=>k==='success'));
 }finally{f.close()}
});
test('revoke confirmation binds one current original share and is canceled on account change',async()=>{
 const f=fixture(async path=>path==='/mail/smtp'?{enabled:false}:[share]);try{
  await f.view.openFileShare(entry);f.view.revokeFileShare(share);assert(f.view.shareRevokeOpen.value);f.b.props.csrf='replacement';await f.view.confirmRevokeFileShare();assert(!f.calls.some(x=>x[1]==='DELETE'));
 }finally{f.close()}
});
test('SMTP close clears entered secrets and disposed callback cannot publish settings',async()=>{
 const d=defer(),f=fixture(async(path,method)=>method==='PUT'?d.promise:{host:'smtp.example.test',port:587,mode:'starttls',username:'fixture',from:'sender@example.test',enabled:true});try{
  await f.view.openMailConfig();f.view.mailDraft.value.password='fixture-only';f.view.mailConfigOpen.value=false;assert.equal(f.view.mailDraft.value.password,'');
  await f.view.openMailConfig();const p=f.view.saveMailConfig();f.close();d.resolve({host:'late-private'});await p;assert.equal(f.view.mailSettings.value,null);assert(!f.messages.some(([k])=>k==='success'));
 }finally{f.close()}
});
test('actual UI hides global-only actions from restricted file users and labels immutable original target',()=>{
 assert(component.includes(`v-if="entry.kind === 'file' && canUseSharedInfrastructure" command="cloud"`));
 assert(component.includes('v-if="shareURL && canUseSharedInfrastructure" class="file-share-mail"'));
 assert(component.includes('shareOrigin.label')&&component.includes('cloudOrigin.label'));
});
