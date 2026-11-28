export interface SSHJailPolicy {
  name: string;
  max_retry?: number | null;
  find_time_seconds?: number | null;
  ban_time_seconds?: number | null;
  policy_detail?: string;
}
export interface BanStatus {
  installed: boolean;
  active: boolean;
  jails: SSHJailPolicy[];
}
export interface MonitorCPU {
  logical_cores: number;
  frequency_mhz: number | null;
  frequency_source?: string;
  sampled_at: string;
}
export function rootLoginLabel(value: string | undefined): string {
  return ({ yes: "允许", no: "禁止", "prohibit-password": "禁止密码登录",
    "without-password": "禁止密码登录", "forced-commands-only": "仅限强制命令" } as Record<string, string>)[value || ""] || (value ? "未知策略" : "—");
}
export function authenticationLabel(value: string | undefined): string {
  return value === "yes" ? "已启用" : value === "no" ? "已禁用" : "—";
}
function integer(value: unknown, minimum: number): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= minimum;
}
export function policyDuration(seconds: number): string {
  if (!integer(seconds, -1)) return "暂不可读取";
  if (seconds === -1) return "永久";
  if (seconds === 0) return "0 秒";
  const units = [[86400, "天"], [3600, "小时"], [60, "分钟"], [1, "秒"]] as const;
  const parts: string[] = [];
  for (const [size, label] of units) {
    const count = Math.floor(seconds / size);
    if (count) parts.push(`${count} ${label}`);
    seconds %= size;
  }
  return parts.join(" ");
}
export function sshBanSummary(status: BanStatus, ready: boolean, loading: boolean): {label: string; title: string} {
  const unknown = { label: "暂不可读取", title: "尚不能核对 SSH 的实际封禁策略" };
  if (loading) return { label: "读取中", title: "正在核对 SSH 封禁策略" };
  if (!ready) return unknown;
  if (!status.installed) return { label: "未安装防护", title: "Fail2ban 尚未安装" };
  if (!status.active) return { label: "防护未运行", title: "Fail2ban 当前未运行" };
  const jail = status.jails.find(item => item.name === "sshd");
  if (!jail) return { label: "未启用 SSH 防护", title: "运行中的 Jail 不包含 sshd" };
  if (jail.policy_detail || !integer(jail.ban_time_seconds, -1)) return unknown;
  const duration = policyDuration(jail.ban_time_seconds);
  const window = integer(jail.find_time_seconds, 1) && integer(jail.max_retry, 1)
    ? `${policyDuration(jail.find_time_seconds)}内 ${jail.max_retry} 次失败后，` : "";
  return { label: duration, title: `SSH 防护（sshd）：${window}封禁 ${duration}；这是当前基础策略，单个 IP 的实际到期时间可能不同` };
}
export function monitorCPUDescription(cpu: MonitorCPU | null | undefined, generatedAt: string, elapsedMillis: number): {label: string; title: string; cores?: string; frequency?: string} {
  if (!cpu) return { label: "核心/频率暂不可用", title: "尚未取得 CPU 硬件信息" };
  const cores = integer(cpu.logical_cores, 1) && cpu.logical_cores <= 1048576 ? `${cpu.logical_cores} 核心` : "核心数暂不可用";
  const age = Date.parse(generatedAt) + elapsedMillis - Date.parse(cpu.sampled_at);
  if (!Number.isFinite(age) || !Number.isFinite(elapsedMillis) || elapsedMillis < 0 || age < -30000 || age > 45000)
    return { label: `${cores} · 频率读数已过期`, title: "等待下一次实际 CPU 频率读取" };
  if (typeof cpu.frequency_mhz !== "number" || !Number.isFinite(cpu.frequency_mhz) || cpu.frequency_mhz <= 0 || cpu.frequency_mhz > 100000 || cpu.frequency_source !== "proc_cpuinfo")
    return { label: `${cores} · 频率未提供`, title: "内核没有提供可核对的 CPU 频率；不使用型号中的标称频率代替" };
  const frequency = cpu.frequency_mhz >= 1000 ? `${(cpu.frequency_mhz / 1000).toFixed(2)} GHz` : `${cpu.frequency_mhz.toFixed(2)} MHz`;
  return { label: `${cores} · ${frequency}`, cores, frequency, title: "内核可见逻辑 CPU 的平均报告频率，并非最大频率" };
}
