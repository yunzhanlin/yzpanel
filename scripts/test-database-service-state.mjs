import test from 'node:test';
import assert from 'node:assert/strict';
import { databaseServiceView } from '../web/src/databaseServiceState.ts';
const server = (status = 'running') => ({ id:'0123456789abcdef0123456789abcdef', release_id:'mysql-8.0.46', port:13772, status });
const actual = (service_state = 'active') => ({ id:server().id, release_id:'mysql-8.0.46', port:13772, service_state, authenticated:true, version:'8.0.46' });

test('a stopped record with a verified boot-started service remains attention until explicit choice', () => {
  const record=Object.freeze(server('stopped')), observed=Object.freeze(actual());
  const view=databaseServiceView(record,observed,true);
  assert.equal(view.state,'attention');
  assert.deepEqual(view.actions,[{action:'start',label:'保留运行'},{action:'stop',label:'停止'}]);
  assert.match(view.detail,/记录为已停止/);
  assert.equal(record.status,'stopped');
});
test('a running record whose service stopped exposes restart-or-keep-stopped choices without claiming success', () => {
  const view=databaseServiceView(server(),actual('inactive'),true);
  assert.equal(view.state,'attention');
  assert.deepEqual(view.actions,[{action:'start',label:'启动'},{action:'stop',label:'保持停止'}]);
});
test('matching running and stopped states retain their normal service operations', () => {
  assert.deepEqual(databaseServiceView(server(),actual(),true),{state:'running',detail:'',actions:[{action:'stop',label:'停止'}]});
  assert.deepEqual(databaseServiceView(server('stopped'),actual('inactive'),true),{state:'stopped',detail:'',actions:[{action:'start',label:'启动'}]});
});
test('cached, missing and unknown observations never become stopped or actionable', () => {
  for(const [observation,loaded] of [[actual('inactive'),false],[undefined,true],[actual('unknown'),true],[actual('deactivating'),true]]) {
    const view=databaseServiceView(server('stopped'),observation,loaded);
    assert.equal(view.state,'attention');assert.deepEqual(view.actions,[]);
  }
});
test('a wrong instance, release or port cannot be adopted as a matching resource', () => {
  for(const change of [{id:'another-instance'},{release_id:'mysql-8.4.11'},{port:13771}])
    for(const state of ['active','inactive']) {
      const view=databaseServiceView(server('stopped'),{...actual(state),...change},true);
      assert.equal(view.state,'attention');assert.deepEqual(view.actions,[]);
    }
});
test('failed authentication or mismatched SQL version offers safe stop but never keep-running or restart', () => {
  for(const change of [{authenticated:false},{authenticated:undefined},{version:'8.4.11'},{version:undefined}]) {
    const view=databaseServiceView(server('stopped'),{...actual(),...change},true);
    assert.equal(view.state,'attention');assert.deepEqual(view.actions,[{action:'stop',label:'停止'}]);
  }
});
test('failed services can retry through normal tasks; incomplete creation or recovery cannot be bypassed', () => {
  assert.deepEqual(databaseServiceView(server(),actual('failed'),true).actions,[{action:'start',label:'启动'},{action:'stop',label:'停止'}]);
  assert.equal(databaseServiceView(server('creating'),actual(),true).state,'creating');
  for(const status of ['creating','needs_attention','updating']) assert.deepEqual(databaseServiceView(server(status),actual(),true).actions,[]);
});

test('an inspection deferred during an instance task offers no service controls', () => {
  const view = databaseServiceView(server(), {
    ...actual(), authenticated: undefined, version: undefined, inspection_deferred: true,
  }, true);
  assert.equal(view.state, 'attention');
  assert.match(view.detail, /实例任务结束后刷新/);
  assert.deepEqual(view.actions, []);
});

test('Oracle security patch uses the executor expected SQL label for the exact release', () => {
  const record = {...server(), release_id:'mysql-8.4.13.1'};
  const observation = {...actual(), release_id:record.release_id, expected_version:'8.4.13', version:'8.4.13'};
  assert.equal(databaseServiceView(record,observation,true).state,'running');
  for (const changed of [
    {...observation,expected_version:undefined},
    {...observation,release_id:'mysql-8.4.13'},
    {...observation,version:'8.4.11'},
    {...observation,authenticated:false},
  ]) assert.equal(databaseServiceView(record,changed,true).state,'attention');
});
