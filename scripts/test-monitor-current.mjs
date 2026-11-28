import test from 'node:test';
import assert from 'node:assert/strict';
import { monitorSampleFresh, monitorCurrentValue, monitorMetricValue } from '../web/src/monitorCurrent.ts';
const clock='2026-10-16T04:00:00Z';
const at=Date.parse(clock)/1000;
const point=(fields={})=>({sampled_at:at,samples:1,failures:0,cpu_percent:25,...fields});
test('current sample expires with monotonic elapsed time, independently of browser wall clock',()=>{
 assert.equal(monitorCurrentValue(point(),'cpu_percent',clock,45000),25);
 assert.equal(monitorCurrentValue(point(),'cpu_percent',clock,45001),null);
 assert.equal(monitorCurrentValue(point({sampled_at:at-60}),'cpu_percent',clock,0),null);
 for(const time of ['', 'not-a-date']) assert.equal(monitorSampleFresh(point(),time,0),false);
 for(const elapsed of [-1,NaN,Infinity]) assert.equal(monitorSampleFresh(point(),clock,elapsed),false);
 assert.equal(monitorSampleFresh(point({sampled_at:at+31}),clock,0),false);
});
test('missing, failed and stale observations never become normal zero',()=>{
 for(const p of [null,undefined,point({failures:1}),point({cpu_percent:null}),point({cpu_percent:NaN}),point({cpu_percent:-1})]) assert.equal(monitorCurrentValue(p,'cpu_percent',clock,0),null);
 assert.equal(monitorCurrentValue(point({cpu_percent:0}),'cpu_percent',clock,0),0);
 assert.equal(monitorCurrentValue(point({network_percent:500}),'network_percent',clock,0),500);
 assert.equal(monitorCurrentValue(point(),'network_percent',clock,0),null);
});
test('load, TCP and utilization alerts retain their actual units',()=>{
 assert.equal(monitorMetricValue('load',5.21),'5.21');
 assert.equal(monitorMetricValue('tcp',1234),'1,234 个');
 assert.equal(monitorMetricValue('network',500),'500.0%');
 assert.equal(monitorMetricValue('disk_io',0),'0.0%');
});
