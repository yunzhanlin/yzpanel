import type { BanStatus } from "./serverSummary";
import type { SSHSettings } from "./sshChangeFlow";

export type SSHConfigField = keyof SSHSettings;
const sshFields: readonly SSHConfigField[] = [
  "ports", "permit_root_login", "password_authentication",
  "pubkey_authentication", "max_auth_tries",
];
export function isSSHConfigField(value: unknown): value is SSHConfigField {
  return typeof value === "string" && sshFields.includes(value as SSHConfigField);
}
export interface IntrusionPolicySettings {
  max_retry: number;
  find_time_minutes: number;
  ban_time_minutes: number;
}
function integerIn(value: unknown, min: number, max: number): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= min && value <= max;
}
export function intrusionPolicyFromStatus(status: BanStatus): IntrusionPolicySettings {
  const matches = Array.isArray(status.jails) ? status.jails.filter(jail => jail?.name === "sshd") : [];
  if (!status.installed || !status.active || matches?.length !== 1 || matches[0].policy_detail)
    throw new Error("尚不能核实当前 sshd 封禁策略，请重新读取后再修改");
  const jail = matches[0];
  if (!integerIn(jail.max_retry, 2, 20) ||
      !integerIn(jail.find_time_seconds, 60, 86400) || jail.find_time_seconds % 60 !== 0 ||
      !integerIn(jail.ban_time_seconds, 600, 604800) || jail.ban_time_seconds % 60 !== 0)
    throw new Error("当前 sshd 策略不能无损转换为此编辑器支持的分钟设置，未套用默认值");
  return {
    max_retry: jail.max_retry,
    find_time_minutes: jail.find_time_seconds / 60,
    ban_time_minutes: jail.ban_time_seconds / 60,
  };
}
export function sameIntrusionPolicy(a: IntrusionPolicySettings, b: IntrusionPolicySettings): boolean {
  return a.max_retry === b.max_retry && a.find_time_minutes === b.find_time_minutes && a.ban_time_minutes === b.ban_time_minutes;
}
