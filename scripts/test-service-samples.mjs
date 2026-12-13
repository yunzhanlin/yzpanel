import test from "node:test";
import assert from "node:assert/strict";
import {requestRate, fpmColumns, counterRate, responseTimes, phpColumns, nginxColumns, sampleProcess, processColumns, sampleCSV, kibRate, sqlCount, transactionRate, nginxLogRows} from "../web/src/serviceSamples.ts";

const at = (n) => new Date(1797100000000 + n*1000).toISOString();
const samples = sampleProcess([],at(0),"a",{cpu_nanoseconds:12,memory_bytes:0,tasks:2});
test("process CPU rate requires continuous identity, time and counters", () => {
  assert.deepEqual(samples[0].values,[0,null,2]);
  const next=sampleProcess(samples,at(5),"a",{cpu_nanoseconds:5000000012,memory_bytes:1048576,tasks:0});
  assert.deepEqual(next[1].values,[1,100,0]);
  for(const [time,gen,cpu] of [[5,"b",99],[5,undefined,99],[0,"a",14],[-1,"a",40],[350,"a",40],[5,"a",11]]){
    const reset=sampleProcess(samples,at(time),gen,{cpu_nanoseconds:cpu});
    assert.equal(reset.length,1);
    assert.equal(reset[0].values[1],null);
  }
  assert.deepEqual(sampleProcess(samples,"bad","a",{}),[]);
  assert.deepEqual(sampleProcess(samples,at(5),"a",{tasks:-1,memory_bytes:Infinity}).at(-1).values,[null,null,null]);
});
test("the series retains 60 observations and exports absent values as empty fields",()=>{
  let list=samples;
  for(let i=1;i<65;i++)list=sampleProcess(list,at(i),"a",{tasks:i});
  assert.equal(list.length,60);
  assert.equal(list[0].at,Date.parse(at(5)));
  const csv=sampleCSV(processColumns,list).split("\r\n");
  assert.equal(csv.length,61);
  assert.equal(csv.at(-1),at(64)+",,,64");
});
test("MySQL traffic and explicit transaction counters reject missing values and resets",()=>{
  assert.equal(sqlCount("0"),0);
  assert.equal(sqlCount(""),null);
  assert.equal(kibRate("512","2560",2),1);
  assert.equal(kibRate("1024","1024",1),0);
  for(const args of [["0","12",0],["12","1",2],["5",undefined,1],["2","9007199254740992",2]]){
    assert.equal(kibRate(...args),null);
  }
  const before={com_commit:"3",com_rollback:"1"},after={com_commit:"7",com_rollback:"2"};
  assert.equal(transactionRate(before,after,2),2.5);
  assert.equal(transactionRate(before,{com_commit:"9"},2),null);
  assert.equal(transactionRate(before,{...after,com_rollback:"0"},2),null);
});
test("Nginx levels are classified from the prefix, independently from the keyword",()=>{
  const log="2026/12/13 12:00:01 [warn] first /error\r\n[error] second\nother [error] third\n[emerg] fourth\n";
  assert.deepEqual(nginxLogRows(log,"").map(i=>i.level),["warn","error","其他","emerg"]);
  assert.deepEqual(nginxLogRows(log," FIRST ").map(i=>i.level),["warn"]);
  assert.deepEqual(nginxLogRows("",""),[]);
});

test("queue and connection series retain zero and leave unavailable samples blank",()=>{
  const php=sampleProcess([],at(0),"a",{},[0,1]);
  assert.equal(php[0].values.length,phpColumns.length);
  assert.deepEqual(php[0].values.slice(3),[0,1]);
  const ng=sampleProcess([],at(0),"a",{},[3,0,-1,undefined]);
  assert.equal(ng[0].values.length,nginxColumns.length);
  assert.ok(sampleCSV(nginxColumns,ng).endsWith(",3,0,,"));
});
test("connection attempts require a consistent interval and monotonic totals",()=>{
  assert.equal(counterRate("8","10",5),.4);
  assert.equal(counterRate("8","7",5),null);
  assert.equal(counterRate("0","1",0),null);
});
test("response statistics exclude failures and use the nearest rank",()=>{
  const failed={code:500,elapsed:5000};
  assert.equal(responseTimes([failed]),undefined);
  const probes=Array.from({length:20},(_,i)=>({code:200,elapsed:19-i}));
  assert.deepEqual(responseTimes([...probes,failed]),{mean:10,p95:18,peak:19});
});

test("FPM samples and CSV preserve zero, unavailable slow logs and worker counts",()=>{
  const rows=sampleProcess([],at(1),"a",{},[0,2,1,1,4,undefined]);
  assert.equal(rows[0].values.length,fpmColumns.length);
  assert.ok(sampleCSV(fpmColumns,rows).endsWith(",0,2,1,1,4,"));
  const stopped=sampleProcess(rows,at(5),"b",{},[0,1,1,0,0,0]);
  assert.equal(stopped.length,1);
  assert.ok(sampleCSV(fpmColumns,stopped).endsWith(",0,1,1,0,0,0"));
});
test("Nginx rate ignores restart, counter reset and stale samples",()=>{
  const prev={at:1000,generation:"old",requests:12};
  assert.equal(requestRate(prev,6000,"old",19),1.4);
  assert.equal(requestRate(prev,6000,"old",12),0);
  for (const args of [[6000,"new",20],[6000,"old",8],[6000,undefined,17],[1500,"old",13],[302000,"old",15]])
    assert.equal(requestRate(prev,...args),null);
});
