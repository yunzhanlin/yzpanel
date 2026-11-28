import test from 'node:test';
import assert from 'node:assert/strict';
import { createHostRebootAttempt, hostRebootCommand } from '../web/src/hostReboot.ts';

const proof = { password: 'local-test-proof', code: '', confirmation: 'REBOOT' };

function fixture(overrides = {}) {
  const calls = [];
  const grant = { token: 'test-capability', expires_at: Date.now() / 1000 + 120, elevated: true, user: 'root', purpose: 'host-reboot' };
  const session = { id: 'test-session', user: 'root', running: true, purpose: 'host-reboot' };
  const transport = {
    hostname: async () => { calls.push('hostname'); return 'test-host'; },
    authorize: async value => { calls.push('authorize'); assert.equal(value, proof); return grant; },
    create: async value => { calls.push('create'); assert.equal(value, grant); return session; },
    input: async (value, cap, command) => {
      calls.push('input'); assert.equal(value, session); assert.equal(cap, grant);
      assert.equal(command, 'exec /usr/bin/systemctl reboot\r');
    },
    close: async () => { calls.push('close'); },
    ...overrides,
  };
  return { calls, grant, session, transport };
}

test('fresh proof and two hostname checks precede a single fixed command; completed intent cannot replay', async () => {
  const f = fixture(), run = createHostRebootAttempt('test-host', f.transport, () => true);
  assert.equal((await run(proof)).state, 'submitted');
  assert.deepEqual(f.calls, ['hostname', 'authorize', 'create', 'hostname', 'input']);
  await assert.rejects(run(proof), /已经提交或结果不明/);
  assert.equal(f.calls.filter(v => v === 'input').length, 1);
  assert.equal(hostRebootCommand.includes('test-host'), false);
});

test('a lost command response stays uncertain and cannot be retried or followed by a racing close', async () => {
  let writes = 0;
  const f = fixture({ input: async () => { writes++; throw new Error('response lost'); } });
  const run = createHostRebootAttempt('test-host', f.transport, () => true);
  assert.equal((await run(proof)).state, 'uncertain');
  await assert.rejects(run(proof), /不得自动重发/);
  assert.equal(writes, 1); assert.equal(f.calls.includes('close'), false);
});

test('cancel while authorization is in flight never creates a session or sends a command', async () => {
  let active = true;
  const f = fixture();
  f.transport.authorize = async () => { active = false; return f.grant; };
  await assert.rejects(createHostRebootAttempt('test-host', f.transport, () => active)(proof), /已取消/);
  assert.deepEqual(f.calls, ['hostname']);
});

test('cancel after session creation closes that session without issuing the command', async () => {
  let active = true;
  const f = fixture();
  f.transport.create = async () => { f.calls.push('create'); active = false; return f.session; };
  await assert.rejects(createHostRebootAttempt('test-host', f.transport, () => active)(proof), /已取消/);
  assert.deepEqual(f.calls, ['hostname', 'authorize', 'create', 'close']);
});

test('changed target after proof closes only the newly owned session, not an existing terminal', async () => {
  let reads = 0;
  const f = fixture({ hostname: async () => ++reads === 1 ? 'test-host' : 'another-host' });
  await assert.rejects(createHostRebootAttempt('test-host', f.transport, () => true)(proof), /服务器已变化/);
  assert.deepEqual(f.calls, ['authorize', 'create', 'close']);
});

test('leaving the page during the final hostname read closes the owned session before input', async () => {
  let reads = 0, active = true;
  const f = fixture({ hostname: async () => { if (++reads === 2) active = false; return 'test-host'; } });
  await assert.rejects(createHostRebootAttempt('test-host', f.transport, () => active)(proof), /已取消/);
  assert.deepEqual(f.calls, ['authorize', 'create', 'close']);
});

test('wrong privilege and expired capability fail before session creation; wrong session is closed', async () => {
  for (const change of [{ elevated: false }, { user: 'panel-task' }, { token: '' }, { expires_at: 1 }, { purpose: undefined }, { purpose: 'interactive' }]) {
    const f = fixture();Object.assign(f.grant, change);
    await assert.rejects(createHostRebootAttempt('test-host', f.transport, () => true)(proof), /授权无效/);
    assert.equal(f.calls.includes('create'), false);assert.equal(f.calls.includes('input'), false);
  }
  const f = fixture();f.session.user = 'panel-task';
  await assert.rejects(createHostRebootAttempt('test-host', f.transport, () => true)(proof), /会话状态无效/);
  assert.equal(f.calls.at(-1), 'close');assert.equal(f.calls.includes('input'), false);
});

test('an older server or mismatched purpose cannot silently fall back to a general Root session', async () => {
  const f = fixture();delete f.session.purpose;
  await assert.rejects(createHostRebootAttempt('test-host', f.transport, () => true)(proof), /会话状态无效/);
  assert.equal(f.calls.at(-1), 'close');assert.equal(f.calls.includes('input'), false);
});

test('double submit while proof is pending cannot allocate a second session', async () => {
  let release;
  const f = fixture();
  f.transport.authorize = () => new Promise(resolve => { release = resolve; });
  const run = createHostRebootAttempt('test-host', f.transport, () => true);
  const first = run(proof);
  await Promise.resolve();await Promise.resolve();
  await assert.rejects(run(proof), /请勿重复提交/);
  release(f.grant);assert.equal((await first).state, 'submitted');
  assert.equal(f.calls.filter(v => v === 'create').length, 1);
});

test('bad confirmation and failed cleanup never turn into a reboot or a false cleanup success', async () => {
  const f = fixture();
  await assert.rejects(createHostRebootAttempt('test-host', f.transport, () => true)({ ...proof, confirmation: 'ROOT' }), /REBOOT/);
  assert.equal(f.calls.length, 0);
  let active = true;
  f.transport.create = async () => { active = false; return f.session; };
  f.transport.close = async () => { throw new Error('close unavailable'); };
  await assert.rejects(createHostRebootAttempt('test-host', f.transport, () => active)(proof), /关闭未确认/);
  assert.equal(f.calls.includes('input'), false);
});
