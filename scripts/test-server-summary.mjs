import test from 'node:test';
import assert from 'node:assert/strict';
import { rootLoginLabel, authenticationLabel, policyDuration, sshBanSummary, monitorCPUDescription } from '../web/src/serverSummary.ts';

test('SSH authentication modes retain the distinction between password prohibition and no root access', () => {
  assert.equal(rootLoginLabel('without-password'), '禁止密码登录');
  assert.equal(rootLoginLabel('prohibit-password'), rootLoginLabel('without-password'));
  assert.equal(rootLoginLabel('no'), '禁止');
  assert.equal(rootLoginLabel('forced-commands-only'), '仅限强制命令');
  assert.equal(rootLoginLabel('future-mode'), '未知策略');
  assert.equal(rootLoginLabel(undefined), '—');
  assert.equal(authenticationLabel('yes'), '已启用');
  assert.equal(authenticationLabel('no'), '已禁用');
  assert.equal(authenticationLabel(''), '—');
});
const jail = { name: 'sshd', max_retry: 5, find_time_seconds: 600, ban_time_seconds: 600 };
const active = { installed: true, active: true, jails: [jail] };
test('SSH summary uses the running sshd policy and never a different jail or editor defaults', () => {
  const r = sshBanSummary(active, true, false);
  assert.equal(r.label, '10 分钟');
  assert.match(r.title, /10 分钟内 5 次失败/);
  assert.match(r.title, /单个 IP 的实际到期时间可能不同/);
  assert.equal(sshBanSummary({ ...active, jails: [{ ...jail, name: 'nginx-http-auth' }] }, true, false).label, '未启用 SSH 防护');
  for (const time of [undefined, null, NaN, -2, Infinity, '600', Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(sshBanSummary({ ...active, jails: [{ ...jail, ban_time_seconds: time }] }, true, false).label, '暂不可读取');
  }
});
test('failed, partial, inactive and in-flight observations do not advertise a previous valid duration', () => {
  assert.equal(sshBanSummary(active, false, false).label, '暂不可读取');
  assert.equal(sshBanSummary(active, true, true).label, '读取中');
  assert.equal(sshBanSummary({ ...active, active: false }, true, false).label, '防护未运行');
  assert.equal(sshBanSummary({ ...active, installed: false }, true, false).label, '未安装防护');
  assert.equal(sshBanSummary({ ...active, jails: [{ ...jail, policy_detail: 'timeout' }] }, true, false).label, '暂不可读取');
});
test('permanent and zero-duration policies stay distinct from missing values', () => {
  assert.equal(policyDuration(-1), '永久');
  assert.equal(policyDuration(0), '0 秒');
  assert.equal(policyDuration(86461), '1 天 1 分钟 1 秒');
  assert.equal(policyDuration(3600), '1 小时');
  assert.equal(policyDuration(1.5), '暂不可读取');
  for (const [n, label] of [[-1, '永久'], [0, '0 秒']])
    assert.equal(sshBanSummary({ ...active, jails: [{ ...jail, ban_time_seconds: n }] }, true, false).label, label);
});
const clock = '2026-10-25T10:00:00Z';
const cpu = { logical_cores: 2, frequency_mhz: 1000.222, frequency_source: 'proc_cpuinfo', sampled_at: clock };
test('CPU summary uses kernel mean and real units, with no invented maximum clock', () => {
  assert.equal(monitorCPUDescription(cpu, clock, 0).label, '2 核心 · 1.00 GHz');
  assert.equal(monitorCPUDescription(cpu, clock, 0).cores, '2 核心');
  assert.equal(monitorCPUDescription(cpu, clock, 0).frequency, '1.00 GHz');
  assert.equal(monitorCPUDescription({ ...cpu, frequency_mhz: 333.5 }, clock, 0).label, '2 核心 · 333.50 MHz');
  assert.equal(monitorCPUDescription({ ...cpu, frequency_mhz: .2 }, clock, 0).label, '2 核心 · 0.20 MHz');
  assert.match(monitorCPUDescription(cpu, clock, 0).title, /并非最大频率/);
});
test('legacy, unsupported, malformed and absent CPU reports cannot become fabricated zero or advertised MHz', () => {
  assert.equal(monitorCPUDescription(null, clock, 0).label, '核心/频率暂不可用');
  assert.equal(monitorCPUDescription(cpu, clock, 45001).frequency, undefined);
  for (const frequency of [null, undefined, NaN, Infinity, -1, 0, 100001, '1000'])
    assert.equal(monitorCPUDescription({ ...cpu, frequency_mhz: frequency }, clock, 0).label, '2 核心 · 频率未提供');
  assert.match(monitorCPUDescription({ ...cpu, frequency_source: 'model_name' }, clock, 0).label, /频率未提供/);
  for (const cores of [0, -1, 2.5, Infinity, '2'])
    assert.match(monitorCPUDescription({ ...cpu, logical_cores: cores }, clock, 0).label, /^核心数暂不可用/);
});
test('CPU frequency expires using server clock plus monotonic time, including malformed and future readings', () => {
  assert.match(monitorCPUDescription(cpu, clock, 45000).label, /1.00 GHz/);
  for (const elapsed of [45001, -1, NaN, Infinity])
    assert.match(monitorCPUDescription(cpu, clock, elapsed).label, /已过期/);
  for (const [when, sampled] of [['invalid', clock], [clock, 'invalid'], [clock, '2026-10-25T10:00:31Z']])
    assert.match(monitorCPUDescription({ ...cpu, sampled_at: sampled }, when, 0).label, /已过期/);
});
