import test from 'node:test';
import assert from 'node:assert/strict';
import { intrusionPolicyFromStatus, isSSHConfigField, sameIntrusionPolicy } from '../web/src/securityPolicyEditor.ts';

const jail = { name: 'sshd', max_retry: 5, find_time_seconds: 600, ban_time_seconds: 600 };
const active = { installed: true, active: true, jails: [jail] };
const convert = patch => intrusionPolicyFromStatus({ ...active, jails: [{ ...jail, ...patch }] });

test('SSH row routing remains the existing five-field protocol; Fail2ban is a separate editor', () => {
  for (const name of ['ports', 'permit_root_login', 'password_authentication', 'pubkey_authentication', 'max_auth_tries'])
    assert.equal(isSSHConfigField(name), true);
  for (const name of ['ban_time_minutes', 'max_retry', 'source_revision', '__proto__', '', undefined, 1])
    assert.equal(isSSHConfigField(name), false);
});
test('prefill keeps the actual sshd policy, including supported limits, without editor defaults', () => {
  assert.deepEqual(intrusionPolicyFromStatus(active), { max_retry: 5, find_time_minutes: 10, ban_time_minutes: 10 });
  assert.deepEqual(convert({ max_retry: 2, find_time_seconds: 60, ban_time_seconds: 600 }), { max_retry: 2, find_time_minutes: 1, ban_time_minutes: 10 });
  assert.deepEqual(convert({ max_retry: 20, find_time_seconds: 86400, ban_time_seconds: 604800 }), { max_retry: 20, find_time_minutes: 1440, ban_time_minutes: 10080 });
  assert.deepEqual(intrusionPolicyFromStatus({ ...active, jails: [{ ...jail, name: 'other', ban_time_seconds: 3600 }, jail] }), intrusionPolicyFromStatus(active));
});
test('inactive, missing, ambiguous or partially unread policies cannot be applied as defaults', () => {
  for (const status of [
    { ...active, installed: false }, { ...active, active: false },
    { ...active, jails: [] }, { ...active, jails: null }, { ...active, jails: {} },
    { ...active, jails: [jail, jail] }, { ...active, jails: [{ ...jail, name: 'other' }] },
    { ...active, jails: [{ ...jail, policy_detail: 'unreadable' }] },
  ]) assert.throws(() => intrusionPolicyFromStatus(status), /尚不能核实/);
});
test('unsupported permanent, fractional or second-based policies are rejected without rounding or clamping', () => {
  for (const [field, values] of [
    ['max_retry', [1, 21, 2.5, undefined, null, '5', NaN]],
    ['find_time_seconds', [0, 59, 61, 86460, undefined, null, '600', Infinity]],
    ['ban_time_seconds', [-1, 0, 599, 601, 604860, undefined, null, '600', NaN]],
  ]) for (const value of values) assert.throws(() => convert({ [field]: value }), /不能无损转换/);
});
test('a changed live policy fails the pre-submit comparison even when only one field changed', () => {
  const policy = intrusionPolicyFromStatus(active);
  assert.equal(sameIntrusionPolicy(policy, { ...policy }), true);
  for (const key of Object.keys(policy)) assert.equal(sameIntrusionPolicy(policy, { ...policy, [key]: policy[key] + 1 }), false);
});
