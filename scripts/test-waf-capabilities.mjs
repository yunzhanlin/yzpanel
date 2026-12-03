import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { wafCapabilities } from '../web/src/wafCapabilities.ts';

const off = { ccObservation:false, bodyRotation:false, bodyRetention:false };
test('current installed WAF retains all existing capabilities after the health-binding patch', () => {
  for (const version of ['2.5.0','2.5.1','2.5.2','2.6.0','2.6.1', '2.6.2']) {
    assert.deepEqual(wafCapabilities(version,true), {ccObservation:true,bodyRotation:true,bodyRetention:true});
  }
  assert.deepEqual(wafCapabilities('2.3.0',true), {ccObservation:true,bodyRotation:false,bodyRetention:false});
  assert.deepEqual(wafCapabilities('2.4.0',true), {ccObservation:true,bodyRotation:true,bodyRetention:false});
});
test('future versions, aliases, uninstalled apps and Apache cannot invent Nginx capabilities', () => {
  for (const version of ['2.2.0','2.5.2-dev','2.5.2.0','2.5.3','2.6.0-dev','2.6.3','3.0.0','',undefined]) {
    assert.deepEqual(wafCapabilities(version,true),off);
  }
  assert.deepEqual(wafCapabilities('2.5.2',false),off);
  assert.deepEqual(wafCapabilities('2.5.2',true,true),off);
});
test('the workspace uses installed-version capabilities for all three controls', () => {
  const source = readFileSync(new URL('../web/src/WafWorkspace.vue',import.meta.url),'utf8');
  assert.match(source,/wafCapabilities\(status\.value\?\.version, !!status\.value\?\.installed, apache\)/);
  assert.match(source,/computed\(\(\) => apacheCCSupported\.value \|\| installedCapabilities\.value\.ccObservation\)/);
  for (const feature of ['bodyRotation','bodyRetention']) assert.match(source,new RegExp('computed\\(\\(\\) => installedCapabilities\\.value\\.'+feature+'\\)'));
  assert.doesNotMatch(source,/\["2\.3\.0","2\.4\.0","2\.5\.0","2\.5\.1"\]/);
});
