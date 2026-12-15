import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import ts from '../web/node_modules/typescript/lib/typescript.js';
const source=readFileSync(new URL('../web/src/AppModuleManager.vue',import.meta.url),'utf8');
const reportSource=readFileSync(new URL('../web/src/AppModuleReport.vue',import.meta.url),'utf8');
const compile=file=>ts.transpileModule(readFileSync(new URL('../web/src/'+file,import.meta.url),'utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText;
const resourcesURL='data:text/javascript;base64,'+Buffer.from(compile('resourceMetrics.ts')).toString('base64');
const {resourcePercent,resourceSeries}=await import(resourcesURL);
const {moduleReportProvenance}=await import('data:text/javascript;base64,'+Buffer.from(compile('moduleReportProvenance.ts')).toString('base64'));
const dailyJS=compile('dailyReportView.ts').replace(/(['"])\.\/resourceMetrics\1/g,JSON.stringify(resourcesURL));
const {dailyArchivePage,dailyArchiveDetail,dailyFindings,dailyRisk,dailySummary,dailySnapshot,dailyWorkerMessage}=await import('data:text/javascript;base64,'+Buffer.from(dailyJS).toString('base64'));
test('actual dedicated daily view distinguishes missing counters from observed zero and directory inventory',()=>{
 const keys=['sites','running_sites','certificates_due_14_days','failed_site_jobs','failed_runtime_jobs','audit_events_24h'];
 assert(dailySummary(Object.fromEntries(keys.map(key=>[key,0]))).counts.every(v=>v.value===0));
 assert.equal(dailySummary({sites:0}).counts.filter(v=>v.value===null).length,5);
 for(const v of [null,NaN,-1,1.5,'0',Infinity,1e9+1])assert.equal(dailySummary({sites:v}).counts[0].value,null);
 assert.equal(dailySnapshot({reports:[],report_contents_verified:false}),false);
 assert.equal(dailySnapshot({history:[]}),false);assert(dailySnapshot({sites:0}));
 assert.match(reportSource,/<DailyReportSummary v-else-if="id==='daily-report' && dailySnapshot\(report\)"/);
 assert.match(readFileSync(new URL('../web/src/DailyReportSummary.vue',import.meta.url),'utf8'),/缺失数据不表示零值/);
 assert.match(reportSource,/report.report_contents_verified===false/);
});
test('daily archive binds detail to the original day, stored time and size; empty differs from invalid',()=>{
 const row={day:'2026-10-10',resource_id:'2026-10-10',created_at:'2026-10-10T01:00:03Z',bytes:64,record_size_valid:true};
 const corrupt={...row,day:'2026-10-09',resource_id:'2026-10-09',bytes:4194305,record_size_valid:false};
 const base={read_only:true,report_contents_verified:false,offset:0,limit:10,total:2,reports:[row,corrupt]};
 const page=dailyArchivePage(base,0,10);
 assert.equal(page.reports.length,2);assert.equal(page.reports[1].record_size_valid,false);
 assert.deepEqual(dailyArchivePage({...base,total:0,reports:[]},0,10).reports,[]);
 assert.equal(dailyArchivePage({...base,total:3},0,10),undefined);
 assert.equal(dailyArchivePage({...base,reports:[row,row]},0,10),undefined);
 assert.equal(dailyArchivePage({...base,reports:[corrupt,row]},0,10),undefined);
 assert.equal(dailyArchivePage({...base,reports:[{...row,created_at:'2026-02-31T00:00:00Z'},corrupt]},0,10),undefined);
 assert.equal(dailyArchivePage({...base,reports:[row,{...corrupt,record_size_valid:true}]},0,10),undefined);
 assert.equal(dailyArchivePage({...base,offset:10},0,10),undefined);
 const detail={day:row.day,saved_at:row.created_at,bytes:row.bytes,report_contents_verified:true,report:{sites:0,created_at:'2026-10-10T01:00:00Z'}};
 assert.deepEqual(dailyArchiveDetail(detail,page.reports[0]),detail.report);
 for(const changes of [{day:corrupt.day},{saved_at:'2026-10-10T01:00:04Z'},{bytes:65},{report_contents_verified:false},{report:{reports:[]}}])
  assert.equal(dailyArchiveDetail({...detail,...changes},page.reports[0]),undefined);
});
test('actual resource presentation preserves unknown first samples, explicit zero and chart gaps',()=>{
 for(const v of [null,undefined,NaN,Infinity,-1,101,'0'])assert.equal(resourcePercent(v,true),null);
 assert.equal(resourcePercent(0,true,true),0);assert.equal(resourcePercent(0,undefined,true),null);assert.equal(resourcePercent(50,false),null);assert.equal(resourcePercent(50,'true'),null);assert.equal(resourcePercent(50),50);
 assert.deepEqual(resourceSeries([0,10,null,20,30]),['0,180 180,164','540,148 720,132']);assert.deepEqual(resourceSeries([null,null]),[]);assert.deepEqual(resourceSeries([0]),[]);
 const view=dailySummary({resources:{cpu_percent:0,memory_percent:0,memory_available:true,disk_available:4096,disk_percent:50,disk_percent_available:false}});
 assert.deepEqual(view.metrics.map(v=>v.value),[null,0,null]);
 const app=readFileSync(new URL('../web/src/App.vue',import.meta.url),'utf8');assert.match(app,/v-for="\(points,index\) in series\('cpu'\)"/);assert.doesNotMatch(app,/Number\(percent\(overview/);
});
test('actual daily traffic and security view refuses malformed or partial metadata as complete healthy data',()=>{
 const day={date:'2026-10-11',requests:0,bytes:0};assert.equal(dailySummary({traffic:{days:[day]}}).trafficDays.length,1);
 for(const days of [[day,day],[{...day,date:'2026-02-31'}],[{...day,requests:-1}],[{...day,bytes:'0'}]])assert.equal(dailySummary({traffic:{days}}).trafficDays,undefined);
 assert(dailySummary({traffic:{days:[],partial:true}}).trafficPartial);
 assert.equal(dailySummary({security:[{id:'nginx-waf',installed:true,healthy:true,state_unknown:true}]}).security[0].state,'待核对');
 assert.equal(dailySummary({security:[{id:'nginx-waf',installed:false,healthy:true}]}).security[0].state,'未安装');
});
test('actual worker status presentation requires a live fresh observation and never certifies delivery',()=>{
 for(const v of [null,{}, {running:true,fresh:false,state:'saved',report_day:'2026-10-11'},{running:false,fresh:true,state:'saved',report_day:'2026-10-11'},{running:true,fresh:true,state:'generation_failed'},{running:true,fresh:true,state:'saved_partial'},{running:true,fresh:true,state:'saved',report_day:'2026-02-31'}])assert.equal(dailyWorkerMessage(v).observed,false);
 const now=Date.parse('2026-10-11T12:00:00Z'),value={running:true,fresh:true,state:'saved',report_day:'2026-10-11',checked_at:'2026-10-11T12:00:00Z'};
 const known=dailyWorkerMessage(value,now);assert(known.observed);assert.match(known.message,/不代表邮件或 Webhook 已送达/);
 assert(dailyWorkerMessage(value,now+130000).observed);assert(!dailyWorkerMessage(value,now+130001).observed);assert(!dailyWorkerMessage(value,now-1).observed);
 for(const at of [undefined,null,'invalid','2026-02-31T12:00:00Z','2026-10-11T12:00:00.000Z','2026-10-11T12:00:00+00:00'])assert(!dailyWorkerMessage({...value,checked_at:at},now).observed);
 for(const clock of [NaN,Infinity,-Infinity])assert(!dailyWorkerMessage(value,clock).observed);
 const manager=readFileSync(new URL('../web/src/AppModuleManager.vue',import.meta.url),'utf8');assert.match(manager,/dailyWorkerMessage\(dailyWorker.value,reportExportNow.value\)/);assert.match(manager,/reportExportNow.value=Date.now\(\)/);
});
test('actual module actions refuse an unknown install identity before any dispatch',async()=>{
 for(const [name,next,args] of [['execute','async function reviewRemoteTicket',['run']],['uninstall','async function install',[]],['install','defineExpose',[]]]){
  const start=source.indexOf('async function '+name+'('),end=source.indexOf(next,start);assert(start>=0&&end>start);
  const js=ts.transpileModule(source.slice(start,end),{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
  const bindings={definition:{value:{id:'task-manager'}},installedUnknown:{value:true},installed:{value:false},busy:{value:false},canExecutePHP:()=>true,props:{api:()=>assert.fail('unknown record dispatched'),onInstall:()=>assert.fail('unknown record installed')}};
  await new Function('bindings','with(bindings){'+js+';return '+name+';}')(bindings)(...args);
  assert.equal(bindings.busy.value,false);
 }
});
test('unknown record presentation is distinct from known uninstalled and disables install',()=>{
 assert(source.includes('安装状态待核对'));
 assert(source.includes('不能据此认定未安装'));
 assert.match(source,/:disabled="busy \|\| installedUnknown"/);
 assert.match(source,/installedUnknown.value = !page.status \|\| page.status.id !== id/);
 assert.match(source,/typeof page.status.installed !== 'boolean'/);
 assert.match(source,/installed.value = !installedUnknown.value && page.status.installed === true/);
});
test('actual history refresh clears stale result, preserves readonly query and ignores late account replies',async()=>{
 const start=source.indexOf('async function refreshHistory('),end=source.indexOf('function tabChanged(',start);assert(start>=0&&end>start);
 const js=ts.transpileModule(source.slice(start,end),{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
 const make=(api)=>{const bindings={definition:{value:{id:'file-monitor'}},busy:{value:false},historyOffset:{value:50},historyLimit:{value:50},historyFilter:{value:{search:'literal%_marker',site_id:'a'.repeat(32)}},history:{value:{total:99,stale:true}},error:{value:''},scopedHistory:{value:true},visible:{value:true},historyFilterRevision:0,idsAccessGeneration:1,props:{api}};return {bindings,run:new Function('bindings','with(bindings){'+js+';return refreshHistory;}')(bindings)};};
 let resolve;
 const fixture=make((url,...args)=>{assert(url.startsWith('/app-modules/file-monitor/history?'));assert(url.includes('search=literal%25_marker'));assert.equal(args.length,0);return new Promise(r=>resolve=r);});
 const pending=fixture.run(true);assert.equal(fixture.bindings.history.value,undefined);assert.equal(fixture.bindings.historyOffset.value,0);
 fixture.bindings.idsAccessGeneration++;resolve({total:1,read_only:true});await pending;assert.equal(fixture.bindings.history.value,undefined);assert.equal(fixture.bindings.busy.value,false);
 let resolvePreviousFilter;
 const editing=make(()=>new Promise(r=>{resolvePreviousFilter=r;}));
 const previousFilter=editing.run();
 editing.bindings.historyFilterRevision++;
 resolvePreviousFilter({total:3,read_only:true});
 await previousFilter;
 assert.equal(editing.bindings.history.value,undefined);
 let rejectPreviousAccount;
 const switching=make(()=>new Promise((_,reject)=>{rejectPreviousAccount=reject;}));
 const previousAccount=switching.run();
 switching.bindings.idsAccessGeneration++;
 rejectPreviousAccount(new Error('operation from old account'));
 await previousAccount;
 assert.equal(switching.bindings.error.value,'');
 const failed=make(async()=>{throw new Error('original evidence cannot be verified');});await failed.run();assert.equal(failed.bindings.history.value,undefined);assert.match(failed.bindings.error.value,/original evidence/);
 const success=make(async()=>({total:2,read_only:true}));await success.run();assert.deepEqual(success.bindings.history.value,{total:2,read_only:true});
});
test('actual fresh business result clears report warning while untrusted saved report is withheld',()=>{
 const start=source.indexOf('function setReport('),end=source.indexOf('async function show(',start);assert(start>=0&&end>start);
 const js=ts.transpileModule(source.slice(start,end),{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
 const remembered=[],context={generation:1,installationID:'d'.repeat(32)};
 const bindings={reportProvenance:{value:undefined},moduleReportProvenance,reportStateUnknown:{value:true},report:{value:undefined},definition:{value:{id:'daily-report'}},platformHealthSnapshot:{remember:(value,scope)=>remembered.push({value,scope})},platformSnapshotContext:()=>context};
 const setReport=new Function('bindings','with(bindings){'+js+';return setReport;}')(bindings);setReport({result:{fresh:true}});
 assert.equal(bindings.reportStateUnknown.value,false);assert.deepEqual(bindings.report.value,{fresh:true});
 assert.deepEqual(remembered,[],'Other modules must not enter the platform snapshot cache');
 bindings.definition.value.id='platform-ops';setReport({result:{hosts:[],checked_at:'2026-10-15T20:00:00Z',scope:'fixture'}});assert.deepEqual(remembered,[{value:bindings.report.value,scope:context}]);
 assert.match(source,/reportStateUnknown.value = page.report_state_unknown === true/);
 assert.match(source,/!installedUnknown.value && !reportStateUnknown.value && page.report !== null/);
 assert.match(source,/原报告待核对，未据此认定执行成功、失败或没有执行/);
 assert.match(source,/reportStateUnknown.value \|\| needsAccountRead \? undefined : initialModuleInspection/);
});
const monitorView=await import('data:text/javascript;base64,'+Buffer.from(compile('fileMonitorHistory.ts')).toString('base64'));
test('file monitor history binds each detail to the selected event and preserves unknown or expired records',()=>{
 const event={id:'a'.repeat(32),site_id:'b'.repeat(32),time:'2026-11-29T00:10:30Z',action:'check',trigger:'inotify',outcome:'succeeded',changes_count:1};
 const row={site_id:event.site_id,path:'目录/watched.txt',kind:'modified',before:'1'.repeat(64),after:'2'.repeat(64)};
 const detail={format:1,event_id:event.id,time:event.time,total:1,limited:false,rows:[row]};
 const reply={event,state:'available',detail,read_only:true};
 assert.deepEqual(monitorView.monitorHistoryReply(reply,event),reply);
 for(const state of ['legacy','expired'])assert(monitorView.monitorHistoryReply({event,state,detail:null,read_only:true},event));
 for(const mutate of [v=>v.event.id='c'.repeat(32),v=>v.event.time='2026-11-29T00:11:30Z',v=>v.detail.event_id='c'.repeat(32),v=>v.detail.total=0,v=>v.detail.limited=true,v=>v.detail.rows.push({...row}),v=>v.detail.rows[0].path='../elsewhere',v=>v.detail.rows[0].site_id='c'.repeat(32),v=>v.detail.rows[0].after=row.before,v=>v.state='clean',v=>v.read_only=false,v=>v.detail.rows[0].kind='unknown']){const v=structuredClone(reply);mutate(v);assert.equal(monitorView.monitorHistoryReply(v,event),undefined);}
 assert.equal(monitorView.monitorHistoryRows({history:[event,event]}),undefined);
 assert.equal(monitorView.monitorHistoryRows({history:[{...event,time:'2026-02-31T00:00:00Z'}]}),undefined);
 assert.deepEqual(monitorView.monitorHistoryRows({history:[]}),[]);
});
test('file monitor detail distinguishes a genuine zero and a declared bounded sample from a false complete result',()=>{
 const event={id:'a'.repeat(32),time:'2026-11-29T00:10:30Z',action:'check',trigger:'scheduled',outcome:'succeeded'};
 const detail={format:1,event_id:event.id,time:event.time,total:0,limited:false,rows:[]};
 assert(monitorView.monitorHistoryReply({event,state:'available',detail,read_only:true},event));
 const changed={...event,changes_count:205},row={site_id:'b'.repeat(32),path:'a.txt',kind:'created',after:'1'.repeat(64)};
 assert(monitorView.monitorHistoryReply({event:changed,state:'available',detail:{...detail,total:205,limited:true,rows:[row]},read_only:true},changed));
 assert.equal(monitorView.monitorHistoryReply({event:changed,state:'available',detail:{...detail,total:205,limited:false,rows:[row]},read_only:true},changed),undefined);
});
test('file monitor history verifies optional PHP scan state and fixed rule identifiers',()=>{
 const event={id:'a'.repeat(32),site_id:'b'.repeat(32),time:'2026-11-29T00:10:30Z',action:'check',trigger:'scheduled',outcome:'succeeded',changes_count:1};
 const row={site_id:event.site_id,path:'app.PHP',kind:'created',after:'2'.repeat(64)};
 const detail={format:1,event_id:event.id,time:event.time,total:1,limited:false,rows:[row]};
 const reply={event,state:'available',detail,read_only:true};
 for(const report of [{state:'checked',rules:['encoded-code']},{state:'checked'},{state:'limited'},{state:'unverified'}]){
   const result={...reply,detail:{...detail,rows:[{...row,php_scan:report}]}};
   assert.deepEqual(monitorView.monitorHistoryReply(result,event),result);
 }
 for(const report of [{state:'clean'},{state:'checked',rules:['source excerpts']},{state:'checked',rules:['encoded-code','encoded-code']},{state:'limited',rules:['encoded-code']}]){
   const result={...reply,detail:{...detail,rows:[{...row,php_scan:report}]}};
   assert.equal(monitorView.monitorHistoryReply(result,event),undefined);
 }
 const wrongType={...reply,detail:{...detail,rows:[{...row,path:'app.txt',php_scan:{state:'checked'}}]}};
 assert.equal(monitorView.monitorHistoryReply(wrongType,event),undefined);
 assert.equal(monitorView.monitorPHPScanText({state:'checked',rules:['encoded-code']}),'编码解码');
});
test('actual file monitor detail handler discards a late response after lifecycle invalidation',async()=>{
 const source=readFileSync(new URL('../web/src/FileMonitorHistory.vue',import.meta.url),'utf8');
 const handler=source.slice(source.indexOf('async function open('),source.indexOf('\nfunction download('));
 const js=ts.transpileModule(handler,{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
 const row={id:'a'.repeat(32),time:'2026-11-29T00:10:30Z',action:'check',trigger:'scheduled',outcome:'succeeded'};
 let resolve,validations=0;
 const b={props:{active:true,api:path=>{assert.equal(path,'/app-modules/file-monitor/history/'+row.id);return new Promise(r=>resolve=r);}},generation:1,selected:{value:undefined},detail:{value:undefined},pending:{value:false},error:{value:''},monitorHistoryReply:()=>{validations++;assert.fail('stale response was validated');}};
 const open=new Function('bindings','with(bindings){'+js+';return open;}')(b);const promise=open(row);b.generation++;b.props.active=false;resolve({secret:'late response'});await promise;assert.equal(b.detail.value,undefined);assert.equal(validations,0);
});
const kernelView=await import('data:text/javascript;base64,'+Buffer.from(compile('fileMonitorKernel.ts')).toString('base64'));
const kernelBatchFixture=()=>({format:1,id:'1'.repeat(32),site_id:'2'.repeat(32),policy_revision:1,observed_at:'2026-11-29T06:20:00Z',source:'linux-inotify',total:2,limited:false,kernel_overflow:false,directory_reconcile:false,events:[{path:'new.txt',kind:'created',directory:false},{path:'new.txt',kind:'deleted',directory:false}]});
test('kernel event view accepts an actual transient lifecycle and only genuine cookie-linked moves',()=>{
 const batch=kernelBatchFixture();assert(kernelView.kernelBatch(batch));assert.equal(kernelView.kernelEventLabel(batch.events[1].kind),'删除');
 const moved={...batch,events:[{path:'old.txt',kind:'moved-from',directory:false,cookie:1234},{path:'new.txt',kind:'moved-to',directory:false,cookie:1234}]};
 assert(kernelView.kernelBatch(moved));assert.deepEqual(kernelView.kernelMoves(moved),[{cookie:1234,from:'old.txt',to:'new.txt'}]);
 assert.deepEqual(kernelView.kernelMoves({...moved,events:[moved.events[0],{...moved.events[1],cookie:4321}]}),[]);
 assert.deepEqual(kernelView.kernelMoves({...moved,events:[moved.events[0],moved.events[0],moved.events[1]]}),[]);
 for(const mutate of [v=>v.events[0].path='../outside',v=>v.events[0].path='.panel-internal/file',v=>v.events[0].password='untrusted',v=>v.events[0].cookie=1,v=>v.observed_at='2026-02-31T00:00:00Z',v=>v.site_id='invalid',v=>v.events[0].kind='unknown',v=>v.total=1,v=>v.limited=true]){const bad=structuredClone(batch);mutate(bad);assert.equal(kernelView.kernelBatch(bad),false);}
 assert(kernelView.kernelBatch({...batch,total:300,limited:true}));assert(kernelView.kernelBatch({...batch,total:0,events:[],kernel_overflow:true,limited:true}));
});
test('kernel event page binds the requested site and uses actual returned offsets without skipping large batches',()=>{
 const batch=kernelBatchFixture();const page={source:'linux-inotify',read_only:true,available:true,batches:[batch],total:30,offset:0,requested_limit:20,next_offset:1,has_more:true};
 assert(kernelView.kernelPage(page,0,20,batch.site_id));
 const snapshot='45.30.'+'a'.repeat(64);
 assert.equal(kernelView.kernelPage({...page,snapshot},0,20,batch.site_id,'new')?.snapshot,snapshot);
 assert.equal(kernelView.kernelPage(page,0,20,batch.site_id,'new'),undefined);
 assert.equal(kernelView.kernelPage({...page,snapshot:'45.31.'+'a'.repeat(64)},0,20,batch.site_id,'new'),undefined);
 assert.equal(kernelView.kernelPage({...page,snapshot},0,20,batch.site_id,'46.30.'+'b'.repeat(64)),undefined);
 for(const edit of [{offset:1},{next_offset:20},{has_more:false},{batches:[batch,batch]},{read_only:false},{available:false}])assert.equal(kernelView.kernelPage({...page,...edit},0,20,batch.site_id),undefined);
 assert.equal(kernelView.kernelPage(page,0,20,'3'.repeat(32)),undefined);
 assert(kernelView.kernelPage({...page,total:0,batches:[],next_offset:0,has_more:false,available:false},0,20,''));
});
test('actual kernel event loader drops late account replies and a short server page advances by the returned cursor',async()=>{
 const source=readFileSync(new URL('../web/src/FileMonitorKernel.vue',import.meta.url),'utf8');
 const js=ts.transpileModule(source.slice(source.indexOf('async function load('),source.indexOf('\nfunction query(')),{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
 const response={source:'linux-inotify',read_only:true,available:true,batches:[kernelBatchFixture()],total:30,offset:0,requested_limit:20,next_offset:1,has_more:true};
 const b={props:{active:true,enabled:true,api:async()=>response},pending:{value:false},error:{value:''},generation:1,applied:{site:'',search:''},page:{value:undefined},checkedAt:{value:''},offsets:{value:[0]},limit:20,kernelPage:kernelView.kernelPage};
 const load=new Function('bindings','with(bindings){'+js+';return load;}')(b);await load(0);assert.equal(b.page.value.next_offset,1);
 let resolve;b.props.api=()=>new Promise(r=>resolve=r);const pending=load(0);b.generation++;b.props.active=false;resolve(response);await pending;assert.equal(b.page.value.next_offset,1);
 const next=source.slice(source.indexOf('function next('),source.indexOf('\nconst canExportPage'));const nextJS=ts.transpileModule(next,{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;const calls=[];const followingLatest={value:true};new Function('page','load','pending','props','followingLatest',nextJS+';return next;')({value:b.page.value},(...args)=>calls.push(args),{value:false},{snapshots:true},followingLatest)();assert.deepEqual(calls,[[1,'next']]);assert.equal(followingLatest.value,false);
});
test('kernel file CSV includes only the verified page, marks overflow, and escapes spreadsheet formulas',async()=>{
 const source=readFileSync(new URL('../web/src/FileMonitorKernel.vue',import.meta.url),'utf8');
 const start=source.indexOf('function downloadPage()');
 const js=ts.transpileModule(source.slice(start,source.indexOf('\nfunction siteName(',start)),{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
 const {csvRecords}=await import('data:text/javascript;base64,'+Buffer.from(compile('csvRecords.ts')).toString('base64'));
 const fixture=kernelBatchFixture();
 const batch={...fixture,events:[{path:'=unsafe.txt',kind:'created',directory:false}],limited:true,kernel_overflow:true};
 const overflow={...fixture,id:'3'.repeat(32),events:[],total:0,limited:true,kernel_overflow:true};
 const display=kernelView.kernelPage({source:'linux-inotify',read_only:true,available:true,
  batches:[batch,overflow],total:40,offset:5,requested_limit:20,next_offset:7,has_more:true},5,20,fixture.site_id);
 assert(display);
 let download, body;const callbacks=[];
 const link={click(){download=this.download;}};
 const allowed={value:true};
 const run=new Function('displayed','filtered','page','canExportPage','offsets','kernelEventLabel','csvRecords','URL','Blob','document','window',js+';return downloadPage;')(
  {value:display.batches},batch=>batch.events,{value:display},allowed,{value:[0,5]},kernelView.kernelEventLabel,csvRecords,{createObjectURL(blob){body=blob;return 'blob:fixture';},revokeObjectURL(id){callbacks.push(id);}},Blob,
  {createElement:()=>link},{setTimeout:fn=>fn()});
 run();
 assert.equal(download,'file-events-page-2.csv');
 const csv=await body.text();
 assert.equal(csv.trimEnd().split('\r\n').length,3);
 assert(csv.includes(`"'=unsafe.txt"`));assert(csv.includes('"'+overflow.id+'"'));
 assert(!csv.includes('new.txt'));assert(csv.includes('"2","1","是","是"'));
 assert.deepEqual(callbacks,['blob:fixture']);
 allowed.value=false;download=undefined;run();assert.equal(download,undefined);
});
test('actual file monitor export handler cannot export cached policy data from its independent event or history panes',()=>{
 const source=readFileSync(new URL('../web/src/AppModuleManager.vue',import.meta.url),'utf8');
 const sectionJS=ts.transpileModule(source.slice(source.indexOf('function sectionReport('),source.indexOf('\nfunction nfsReadCurrent(')),{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
 const sectionReport=new Function('definition','report','fileMonitorPolicyPage',sectionJS+';return sectionReport;')(
  {value:{id:'file-monitor'}}, {value:{separate_execution_report:true}},
  {value:{policies:[{site_id:'owned-fixture',revision:1}]}}
 );
 const exportJS=ts.transpileModule(source.slice(source.indexOf('function exportReport('),source.indexOf('\nasync function uninstall(')),{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText;
 for(const section of ['kernel-events','history']){
  const actual={get value(){return sectionReport(section);}};
  new Function('exportableReport','definition','URL',exportJS+';return exportReport;')(actual,{value:{id:'file-monitor'}},{createObjectURL:()=>assert.fail('cached policy data exported from another pane')})();
 }
 assert.equal(sectionReport('policies').policies[0].revision,1);
});
test('event time filters preserve local timezone, reject impossible dates and fail before sending a reversed range',()=>{
 const previous=process.env.TZ;process.env.TZ='Asia/Shanghai';
 try{
  assert.deepEqual(kernelView.kernelTimeRange('2026-11-29T08:00','2026-11-29T08:00:01'),{from_time:'2026-11-29T00:00:00.000Z',to_time:'2026-11-29T00:00:01.000Z'});
  assert.deepEqual(kernelView.kernelTimeRange('',''),{from_time:'',to_time:''});
  for(const [from,to] of [['2026-02-31T08:00',''],['2026-11-29T25:00',''],['invalid',''],['2026-11-29T08:00','2026-11-29T07:59:59']])assert.throws(()=>kernelView.kernelTimeRange(from,to));
 }finally{if(previous===undefined)delete process.env.TZ;else process.env.TZ=previous;}
});

test('file monitor policy row controls bind the exact site and revision through confirmation and readback', async () => {
  const source = readFileSync(new URL('../web/src/AppModuleManager.vue', import.meta.url), 'utf8');
  const fn = source.slice(source.indexOf('async function fetchFileMonitorPolicies('), source.indexOf('\nasync function execute(action:'));
  const js = ts.transpileModule(fn, {compilerOptions: {target: ts.ScriptTarget.ES2022}}).outputText;
  const siteID = 'a'.repeat(32);
  const original = {site_id: siteID, revision: 3, enabled: true, signature_verified: true};
  const next = {...original, revision: 4, enabled: false};
  const page = {policies: [original], scope: '实时监控', offset: 100, limit: 50, total: 101, site_id: '', read_only: true};
  const calls = [];
  const messages = [];
  const binding = {
    definition: {value: {id: 'file-monitor'}},
    activeTab: {value: 'policies'},
    visible: {value: true},
    installed: {value: true},
    installedUnknown: {value: false},
    busy: {value: false},
    fileMonitorPolicyStateUnknown: {value: false},
    idsAccessGeneration: 1,
    fileMonitorPolicyPage: {value: page},
    sites: {value: [{id: siteID, name: '验收网站', domain: 'example.invalid'}]},
    error: {value: ''},
    ElMessageBox: {confirm: async text => assert.match(text, /验收网站 · example\.invalid/)},
    ElMessage: {success: text => messages.push(text)},
    props: {api: async (path, method, body) => {
      calls.push([path, method, body]);
      return method === 'GET' ? {...page, policies: [next]} : {result: next};
    }},
  };
  const change = new Function('bindings', 'with(bindings){' + js + ';return changeFileMonitorPolicy;}')(binding);
  await change({...original, revision: 2});
  assert.equal(calls.length, 0);

  const confirm = binding.ElMessageBox.confirm;
  binding.ElMessageBox.confirm = async () => {throw 'cancel';};
  await change(original);
  assert.equal(calls.length, 0);
  assert.equal(binding.busy.value, false);

  binding.ElMessageBox.confirm = async () => {binding.idsAccessGeneration++;};
  await change(original);
  assert.equal(calls.length, 0);

  binding.ElMessageBox.confirm = confirm;
  await change(original);
  assert.deepEqual(calls, [
    ['/app-modules/file-monitor/pause', 'POST', {site_id: siteID, expected_revision: 3}],
    ['/app-modules/file-monitor/policies?limit=50&offset=100', 'GET', undefined],
  ]);
  assert.deepEqual(binding.fileMonitorPolicyPage.value.policies, [next]);
  assert.equal(messages.length, 1);

  binding.props.api = async (path, method, body) => {
    calls.push([path, method, body]);
    return {site_id: 'b'.repeat(32), revision: 5, enabled: true};
  };
  await change(next);
  assert.deepEqual(calls.at(-1), ['/app-modules/file-monitor/resume', 'POST', {site_id: siteID, expected_revision: 4}]);
  assert.equal(binding.fileMonitorPolicyStateUnknown.value, true);
  assert.match(binding.error.value, /回执/);
  assert.deepEqual(binding.fileMonitorPolicyPage.value.policies, [next]);
  assert.equal(messages.length, 1);

  await change(next);
  assert.equal(calls.length, 3);

  const refresh = new Function('bindings', 'with(bindings){' + js + ';return refreshFileMonitorPolicies;}')(binding);
  binding.props.api = async () => ({...page, offset: 0});
  await refresh(100);
  assert.equal(binding.fileMonitorPolicyStateUnknown.value, true);
  assert.deepEqual(binding.fileMonitorPolicyPage.value.policies, [next]);
  binding.props.api = async () => ({...page, policies: [next]});
  await refresh(100);
  assert.equal(binding.fileMonitorPolicyStateUnknown.value, false);
});

test('a date-filtered archive is bound to the active inclusive dates and matched rows',()=>{
 const range={from_day:'2026-10-31',to_day:'2026-11-01'};
 const row=day=>({day,resource_id:day,created_at:'2026-11-03T00:00:00Z',bytes:11,record_size_valid:true});
 const scoped={...range,reports:[row('2026-11-01'),row('2026-10-31')],total:2,offset:0,limit:10,
  read_only:true,report_contents_verified:false};
 assert.deepEqual(dailyArchivePage(scoped,0,10,range).reports.map(item=>item.day),['2026-11-01','2026-10-31']);
 assert.equal(dailyArchivePage(scoped,0,10),undefined);
 assert.equal(dailyArchivePage({...scoped,to_day:'2026-11-02'},0,10,range),undefined);
 assert.equal(dailyArchivePage({...scoped,reports:[row('2026-11-02'),row('2026-10-31')]},0,10,range),undefined);
 assert.equal(dailyArchivePage({...scoped,reports:[row('2026-11-01'),row('2026-10-30')]},0,10,range),undefined);
 assert.equal(dailyArchivePage(scoped,0,10,{from_day:'2026-11-31',to_day:''}),undefined);
});

test('daily findings count affected categories and ignore unknown observations',()=>{
 const security=[{id:'agent',installed:true,healthy:false},{id:'unknown',installed:true,state_unknown:true}];
 const value={failed_site_jobs:7,failed_runtime_jobs:0,certificates_due_14_days:1,security};
 assert.deepEqual(dailyFindings(dailySummary(value)),['失败网站任务 7','14 天内到期证书 1','agent 状态异常']);
 assert.deepEqual(dailyFindings(dailySummary({security,security_error:'offline'})),[]);
 assert.deepEqual(dailyFindings(dailySummary({})),[]);
});

test('daily risk distinguishes incomplete measurements and counts categories once',()=>{
 const report={failed_site_jobs:0,failed_runtime_jobs:0,certificates_due_14_days:0,
 resources:{cpu_percent:0,cpu_available:true,memory_percent:12,disk_percent:30},
 security:[{id:'one',installed:true,healthy:true}]};
 assert.equal(dailyRisk(report).score,0);
 assert.equal(dailyRisk({...report,failed_site_jobs:70}).score,14);
 assert.equal(dailyRisk({...report,security_error:'offline'}).score,null);
 assert.equal(dailyRisk({...report,resources:{}}).score,null);
 const issue=dailyRisk({...report,security:['a','b'].map(id=>({id,installed:true,healthy:false})),resources:{...report.resources,disk_percent:90}});
 assert.equal(issue.score,29);
 assert.equal(issue.findings.length,3);
});

test('kernel page filters keep move pairs and exclude unrelated file events',()=>{
 const batch={...kernelBatchFixture(),events:[
 {kind:'created',directory:false,path:'file'},
 {kind:'moved-from',directory:true,path:'a',cookie:5},
 {kind:'moved-to',directory:true,path:'b',cookie:5}]};
 const filtered=kernelView.kernelFilteredEvents(batch,'move',true);
 assert.equal(filtered.length,2);
 assert.deepEqual(kernelView.kernelMoves({...batch,events:filtered}),[{cookie:5,from:'a',to:'b'}]);
 assert.equal(kernelView.kernelFilteredEvents(batch,'created',true).length,0);
 assert.equal(batch.events.length,3);
});
test('file monitor recording policy distinguishes moves, writes and unverified inputs',()=>{
 assert.equal(kernelView.monitorEventText(31),'全部');
 assert.equal(kernelView.monitorEventText(10),'删除、移动');
 assert.equal(kernelView.monitorEventText(21),'创建、修改、属性变化');
 for (const value of [null,0,32,-1,1.5,"1"]) assert.equal(kernelView.monitorEventText(value),'待核对');
});
