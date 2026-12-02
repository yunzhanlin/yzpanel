import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import ts from '../web/node_modules/typescript/lib/typescript.js';

const require=createRequire(import.meta.url);
const sfc=require('../web/node_modules/@vue/compiler-sfc/dist/compiler-sfc.cjs.js');
const source=sfc.parse(readFileSync(new URL('../web/src/AppModuleManager.vue',import.meta.url),'utf8')).descriptor.scriptSetup.content;
const ast=ts.createSourceFile('AppModuleManager.ts',source,ts.ScriptTarget.Latest,true,ts.ScriptKind.TS);
const declaration=ast.statements.find(n=>ts.isFunctionDeclaration(n)&&n.name?.text==='selected');
assert(declaration,'Use the delivered Vue selection handler');
const actual=ts.transpileModule(declaration.getText(ast),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText;
const row={username:'ownedftp',site_id:'a'.repeat(32),quota_mb:2,quota_files:8,upload_kb:128,download_kb:64,max_sessions:2,client_allow:['127.0.0.1/32'],client_deny:[],expected_sha:'b'.repeat(64)};
function harness(section){
  return new Function('actual','row',`
    const ref=value=>({value});
    const definition=ref({id:'pure-ftpd',fields:Object.keys(row).map(key=>({key,kind:Array.isArray(row[key])?'json':'text'}))});
    const workspace=ref(['overview','account','account-limits','quota','delete'].map(id=>({id})));
    const form=ref({username:'previous',site_id:'c'.repeat(32),password:'must be cleared',confirm:'must be cleared',path:'old site path'});
    const activeTab=ref(${JSON.stringify(section)}),integrityModule=ref(false),selectedPlanID=ref('');
    const ElMessage={info(){},error(){throw Error('Unexpected selection error')}};
    let submissions=0;
    const execute=()=>{submissions++;throw Error('Selecting a row must never submit an operation')};
    const clearWriteOnlyFields=()=>{form.value.password='';form.value.confirm=''};
    eval(actual+';this.select=selected');
    return{select:this.select,form,activeTab,submissions:()=>submissions};
  `)(actual,row);
}
test('real FTP account selection stays in each requested mutation form without submitting it',()=>{
  for(const section of ['account-limits','quota','delete']){
    const h=harness(section);h.select(row);
    assert.equal(h.activeTab.value,section);
    assert.equal(h.form.value.username,row.username);
    assert.equal(h.form.value.expected_sha,row.expected_sha);
    assert.equal(h.form.value.upload_kb,128);
    assert.deepEqual(JSON.parse(h.form.value.client_allow),row.client_allow);
    assert.equal(h.form.value.password,'');assert.equal(h.form.value.confirm,'');assert.equal(h.form.value.path,'');
    assert.equal(h.submissions(),0);
  }
});
test('selecting an FTP service inventory row opens the account page with the actual account identity',()=>{
  for(const section of ['overview','account','transfers']){
    const h=harness(section);h.select(row);
    assert.equal(h.activeTab.value,'account');assert.equal(h.form.value.username,'ownedftp');assert.equal(h.submissions(),0);
  }
});

test('the delivered FTP log tab follows the actual module detail without a second version list', () => {
  const template = sfc.parse(readFileSync(new URL('../web/src/AppModuleManager.vue', import.meta.url),'utf8')).descriptor.template.content;
  const binding = /<FTPTransferHistory\b[\s\S]*?:enabled="([^"]+)"/.exec(template)?.[1];
  assert.ok(binding, 'Use the actual rendered log component binding');
  const assignment = source.split('\n').find(line => line.includes('ftpTransferHistoryAvailable.value = id'));
  assert.ok(assignment, 'Use the actual module detail assignment');
  const bind = new Function('id', 'installed', 'page', 'ftpTransferHistoryAvailable', assignment);
  const enabled = new Function('installed', 'installedUnknown', 'ftpTransferHistoryAvailable', 'return ' + binding);
  for (const version of ['1.0.54-compat7', '1.0.54-compat9', '1.0.54-compat10', '1.0.54-compat11']) {
    const available = {value:false};
    const state = {value:true};
    bind('pure-ftpd', state, {status:{version},ftp_transfer_history_available:true}, available);
    assert.equal(enabled(true, false, available.value), true);
    assert.equal(enabled(true, true, available.value), false);
  }
  for (const capability of [undefined, false, 'true']) {
    const available = {value:true};
    bind('pure-ftpd', {value:true}, {ftp_transfer_history_available:capability}, available);
    assert.equal(enabled(true, false, available.value), false);
  }
});

test("FTP transfer CSV encodes the selected rows without rounding exact bytes", async () => {
  const { ftpTransferCsv } = await import("../web/src/ftpTransferCsv.ts");
  const results = [{
    time: "2026-12-02T10:05:49.123456Z",
    site_id: "first",
    username: "qa-ftp",
    client_ip: "2001:db8::1",
    direction: "download",
    path: '日志,"完成".txt',
    bytes: "9007199254740993",
    kib_per_second: 123.5,
  }, {
    time: "2026-12-02T09:11:17Z",
    site_id: "archived",
    username: "qa-ftp",
    client_ip: "192.0.2.12",
    direction: "upload",
    path: "  =1+1.txt",
    bytes: "0",
    kib_per_second: 0,
  }];
  const csv = ftpTransferCsv(results, new Map([["first", "站点一"]]));
  assert.equal(csv, '\uFEFF"时间（UTC）","站点","账户","客户端 IP","方向","站点内文件","字节","KiB/s"\r\n' +
    '"2026-12-02T10:05:49.123456Z","站点一","qa-ftp","2001:db8::1","下载","日志,""完成"".txt","9007199254740993","123.5"\r\n' +
    '"2026-12-02T09:11:17Z","archived","qa-ftp","192.0.2.12","上传","\'  =1+1.txt","0","0"\r\n');
});
