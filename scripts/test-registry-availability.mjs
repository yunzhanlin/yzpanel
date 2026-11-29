import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { registryUnavailableLabel, registryUpdateLabel, registryModuleName, registryInstalledVersionLabel } from '../web/src/registryAvailability.ts';

test('store distinguishes signed OS restrictions, missing handlers and unverified packages', () => {
  assert.equal(registryUnavailableLabel({package_state:'incompatible'}),'系统待适配');
  assert.equal(registryUnavailableLabel({package_state:'unverified'}),'清单待核对');
  for(const package_state of ['verified','panel-upgrade']) assert.equal(registryUnavailableLabel({package_state}),'需升级面板');
  assert.equal(registryUnavailableLabel(),'当前机器不支持');
  assert.equal(registryUpdateLabel({update_kind:'package-incompatible'}),'系统待适配');
  assert.equal(registryUpdateLabel({update_kind:'package-unverified'}),'清单待核对');
  assert.equal(registryUpdateLabel({update_kind:'package-panel-upgrade'}),'需升级面板');
  assert.equal(registryUpdateLabel({update_kind:'compose-review'}),'核对容器更新');
  assert.equal(registryUpdateLabel({update_supported:true}),'更新应用');
});

test('native program identity and application package revision remain separate', () => {
  assert.equal(registryInstalledVersionLabel({installed_version:'1.30.6',installed_runtime_version:'1.30.6',installed_package_version:'1.30.6-compat1'},'1.30.6-compat2'),'程序 1.30.6 · 应用包 1.30.6-compat1 · 仓库 1.30.6-compat2');
  assert.equal(registryInstalledVersionLabel({installed_runtime_version:'1.30.6'},'1.30.6-compat1'),'程序 1.30.6 · 应用包 未登记 · 仓库 1.30.6-compat1');
  assert.equal(registryInstalledVersionLabel({installed_version:'2.5.2'},'2.5.2'),'已安装 2.5.2 · 仓库 2.5.2');
  assert.equal(registryUpdateLabel({update_supported:true,update_kind:'runtime-package-review'}),'核对应用包');
  assert.equal(registryUpdateLabel({update_kind:'runtime-record-review'}),'核对版本记录');
  assert.equal(registryUpdateLabel({update_supported:true,update_kind:'waf-package-review'}),'核对应用包');
  assert.equal(registryInstalledVersionLabel({installed_version:'2.6.0',waf_package_review:true},'2.6.0'),'已安装 2.6.0 · 应用包 未登记 · 仓库 2.6.0');
  assert.equal(registryInstalledVersionLabel({installed_version:'2.6.0',installed_package_version:'2.6.0'},'2.6.0'),'已安装 2.6.0 · 应用包 2.6.0 · 仓库 2.6.0');
});

test('localized module labels preserve signed names and target mapping', () => {
  const local=[{id:'intrusion-prevention',name:'SSH 防入侵'},{id:'daily-report',name:'每日运维报告'}];
  const app={name:'Anti-intrusion',provider:'panel-module',target:'intrusion-prevention'};
  assert.equal(registryModuleName(app,local),'SSH 防入侵');
  assert.equal(app.name,'Anti-intrusion');
  assert.equal(registryModuleName({name:'aaPanel Daily Report',provider:'panel-module',target:'daily-report'},local),'每日运维报告');
  assert.equal(registryModuleName({name:'Future App',provider:'panel-module',target:'future-app'},local),'Future App');
  assert.equal(registryModuleName({name:'PHP',provider:'runtime',target:'daily-report'},local),'PHP');
});

test('store keeps installed management available while showing package constraints', () => {
  const s=readFileSync(new URL('../web/src/App.vue',import.meta.url),'utf8');
  assert.match(s,/!registryStatus\(app\.id\)\?\.installed && registryStatus\(app\.id\)\?\.supported === false/);
  assert.match(s,/registryUnavailableLabel\(registryStatus\(app\.id\)\)/);
  assert.match(s,/registryUpdateActionLabel\(registryStatus\(app\.id\)\)/);
  assert.match(s,/registryModuleName\(app, softwareApps\.value\.catalog\)/);
  assert.match(s,/清单已核对/);
  assert.doesNotMatch(s,/仅安装或更新时拉取应用包/);
});
