import {test} from 'node:test';
import assert from 'node:assert/strict';
import {omitUnchangedControlDefaults,websiteControlDefaults} from '../web/src/websiteControls.ts';
test('browsing new control tabs leaves historical settings untouched',()=>{
 const original={domains:[],index_files:['index.html']};
 const value={...structuredClone(original),...structuredClone(websiteControlDefaults),denied_paths:[]};
 assert.deepEqual(omitUnchangedControlDefaults(value,original),original);
 assert.ok(value.traffic_limits);assert.equal(value.traffic_limits.enabled,false);
});
test('explicit edits and disabling previously enabled controls remain in the request',()=>{
 const original={traffic_limits:{...websiteControlDefaults.traffic_limits,enabled:true}};
 const disabled=structuredClone(websiteControlDefaults);
 assert.deepEqual(omitUnchangedControlDefaults(disabled,original),{traffic_limits:websiteControlDefaults.traffic_limits});
 const changed=structuredClone(websiteControlDefaults);changed.traffic_limits.per_ip=30;changed.compression.enabled=true;
 const out=omitUnchangedControlDefaults(changed,{});assert.equal(out.traffic_limits.per_ip,30);assert.equal(out.compression.enabled,true);assert.equal(out.hotlink,undefined);
});
