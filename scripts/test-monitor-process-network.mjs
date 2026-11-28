import test from 'node:test';
import assert from 'node:assert/strict';
import { processNetworkScope as scope, processNetworkValue, processNetworkTotal, processNetworkState } from '../web/src/monitorProcessNetwork.ts';
const p = (extra={}) => ({network_state:'measured',network_rx_rate:0,network_tx_rate:1024,...extra});
test('network traffic retains measured idle zero and both directions',()=>{
 assert.equal(processNetworkValue(p(),'network_rx_rate',scope),0);
 assert.equal(processNetworkValue(p(),'network_tx_rate',scope),1024);
 assert.equal(processNetworkTotal(p(),scope),1024);
});
test('legacy, missing, nonfinite, negative and mismatched scope remain unknown',()=>{
 for(const value of [undefined,null,NaN,Infinity,-1]) assert.equal(processNetworkTotal(p({network_rx_rate:value}),scope),null);
 for(const source of ['', 'whole_machine']) assert.equal(processNetworkTotal(p(),source),null);
 assert.equal(processNetworkTotal({},scope),null);
 assert.equal(processNetworkTotal(p({network_rx_rate:Number.MAX_VALUE,network_tx_rate:Number.MAX_VALUE}),scope),null);
});
test('shared, changed, other namespace and resource-limited counters never rank as valid zero',()=>{
 for(const state of ['shared','changed','namespace','limited','unavailable','no_tcp']) {
  assert.equal(processNetworkTotal(p({network_state:state}),scope),null);
  assert.notEqual(processNetworkState(p({network_state:state}),scope),'持续 TCP 连接采样');
 }
});
