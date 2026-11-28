import test from 'node:test';
import assert from 'node:assert/strict';
import {readSiteTrafficDays,trafficAxis,trafficAxisLabel,trafficX,trafficY,formatTrafficBytes} from '../web/src/siteTrafficChart.ts';

const samples=(bytes,requests=bytes)=>bytes.map((value,index)=>({date:`2026-11-${String(20+index).padStart(2,'0')}`,bytes:value,requests:requests[index]}));

test('zero traffic has a nondegenerate scale and both real series stay on zero',()=>{
 const days=readSiteTrafficDays(samples([0,0,0]));
 for(const field of ['bytes','requests']){
  const axis=trafficAxis(days,field);assert.deepEqual(axis.ticks,[4,3,2,1,0]);
  assert.equal(new Set(axis.ticks.map(trafficAxisLabel)).size,5);
  days.forEach(day=>assert.equal(trafficY(day[field],axis),110));
 }
});

test('request and byte values use independently labelled physical units and invert their plotted coordinates',()=>{
 const days=readSiteTrafficDays(samples([700,600,890,862.5,810,910,700].map(v=>Math.round(v*1048576)),[300000,250000,450000,482000,460000,470000,420000]));
 const bytes=trafficAxis(days,'bytes'),requests=trafficAxis(days,'requests');
 assert.equal(bytes.unit,'MB');assert.equal(requests.unit,'万次');
 assert.equal(bytes.divisor,1048576);assert.equal(requests.divisor,10000);
 for(const [field,axis] of [['bytes',bytes],['requests',requests]])for(const day of days){
  const y=trafficY(day[field],axis);assert.ok(y>=14 && y<=110);
  const readFromAxis=(110-y)/96*axis.maximum*axis.divisor;
  assert.ok(Math.abs(readFromAxis-day[field])<.000001,`${field} does not match its labelled axis`);
 }
 assert.equal(formatTrafficBytes(days[3].bytes),'862.50 MB');
});

test('small integer samples never produce repeated rounded byte or request tick labels',()=>{
 const days=readSiteTrafficDays(samples([0,1,2,3]));
 for(const field of ['bytes','requests']){
  const axis=trafficAxis(days,field);assert.equal(new Set(axis.ticks.map(trafficAxisLabel)).size,5);
  assert.ok(axis.ticks.every(Number.isInteger));
 }
 assert.equal(trafficAxis(days,'bytes').unit,'B');assert.equal(trafficAxis(days,'requests').unit,'次');
});

test('units change at their actual binary byte and decimal request boundaries',()=>{
 for(const [value,unit] of [[1023,'B'],[1024,'KB'],[1048576,'MB'],[1073741824,'GB'],[1099511627776,'TB'],[1125899906842624,'PB']]){
  const axis=trafficAxis(samples([value]),'bytes');assert.equal(axis.unit,unit);assert.ok(axis.maximum*axis.divisor>=value);
 }
 for(const [value,unit] of [[9999,'次'],[10000,'万次'],[99999999,'万次'],[100000000,'亿次']])assert.equal(trafficAxis(samples([0],[value]),'requests').unit,unit);
});

test('single-day and seven-day positions are centred or evenly spaced at desktop and phone widths',()=>{
 for(const width of [274,344,702]){
  assert.equal(trafficX(0,7,width),46);assert.equal(trafficX(6,7,width),width-50);
  assert.equal(trafficX(0,1,width),(46+width-50)/2);
  for(let i=1;i<7;i++)assert.ok(trafficX(i,7,width)>trafficX(i-1,7,width));
 }
});

test('missing, unsafe, negative and nonfinite counters are refused instead of plotted as zero',()=>{
 for(const value of [null,undefined,-1,NaN,Infinity,1.2,'1',true,Number.MAX_SAFE_INTEGER+1])for(const key of ['bytes','requests']){
  const days=samples([1]);days[0][key]=value;assert.throws(()=>readSiteTrafficDays(days));
 }
});

test('calendar dates and order are validated, and response samples are copied without changing history',()=>{
 for(const days of [samples([1,2]).reverse(),[...samples([1]),...samples([1])],[{date:'2026-02-30',bytes:1,requests:1}],[{date:'2026-2-2',bytes:1,requests:1}],Array.from({length:8},(_,i)=>({date:`2026-11-${20+i}`,bytes:1,requests:1}))])assert.throws(()=>readSiteTrafficDays(days));
 const original=samples([1,2]);const copy=readSiteTrafficDays(original);assert.deepEqual(copy,original);assert.notEqual(copy[0],original[0]);copy[0].bytes=9;assert.equal(original[0].bytes,1);assert.deepEqual(readSiteTrafficDays([]),[]);
});

test('byte readouts preserve table precision and report invalid values as unknown',()=>{
 assert.equal(formatTrafficBytes(Math.round(56.2*1048576),1),'56.2 MB');
 assert.equal(formatTrafficBytes(0),'0 B');assert.equal(formatTrafficBytes(1125899906842624),'1.00 PB');
 for(const value of [null,NaN,-1,Number.MAX_SAFE_INTEGER+1])assert.equal(formatTrafficBytes(value),'—');
});
