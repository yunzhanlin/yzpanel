export type Sample = { at: number; values: (number | null)[] };
export type Column = readonly [string, string];
type Counters = { tasks?: number; memory_bytes?: number; cpu_nanoseconds?: number };
export const processColumns = [["内存", "MiB"], ["CPU", "%"], ["服务任务", "个"]] as const;
export const phpColumns = [...processColumns, ["请求队列", "个"], ["子进程", "个"]] as const;
export const fpmColumns = [...phpColumns, ["空闲进程", "个"], ["活跃进程", "个"], ["累计请求", "次"], ["慢请求", "次"]] as const;
export const nginxColumns = [...processColumns, ["活动连接", "个"], ["读取请求头", "个"], ["写入响应", "个"], ["空闲等待", "个"]] as const;
export const sqlColumns = [["每秒查询", "QPS"], ["连接线程", "个"], ["活跃线程", "个"], ["接收", "KiB/s"], ["发送", "KiB/s"], ["提交与回滚", "次/s"], ["连接尝试", "次/s"], ["失败连接", "次/s"]] as const;

function count(value: unknown) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : null;
}
export function sqlCount(value: unknown) {
  return typeof value === "string" && /^\d+$/.test(value) ? count(Number(value)) : null;
}
export function counterRate(before: unknown, after: unknown, elapsed: number) {
  const a = sqlCount(before), b = sqlCount(after);
  return a !== null && b !== null && b >= a && Number.isFinite(elapsed) && elapsed >= 1 && elapsed <= 300
    ? (b - a) / elapsed : null;
}
export function kibRate(before: unknown, after: unknown, elapsed: number) {
  const rate = counterRate(before, after, elapsed);
  return rate === null ? null : rate / 1024;
}
export function responseTimes(probes: { elapsed: number; code: number }[]) {
  const times = probes.filter(p => p.code >= 200 && p.code < 400 && count(p.elapsed) !== null)
    .map(p => p.elapsed).sort((a,b) => a-b);
  if (!times.length) return;
  return {
    mean: Math.round(times.reduce((sum,v) => sum+v,0) / times.length),
    p95: times[Math.ceil(times.length * .95)-1],
    peak: times[times.length-1],
  };
}
export function transactionRate(before: Record<string,string>, after: Record<string,string>, elapsed: number) {
  if (!Number.isFinite(elapsed) || elapsed < 1 || elapsed > 300) return null;
  let total = 0;
  for (const key of ["com_commit", "com_rollback"]) {
    const a = sqlCount(before[key]), b = sqlCount(after[key]);
    if (a === null || b === null || b < a) return null;
    total += b - a;
  }
  return Number.isSafeInteger(total) ? total / elapsed : null;
}
export type ProcessSample = Sample & { generation?: string; cpu: number | null };
export function sampleProcess(history: ProcessSample[], timestamp: string, generation: string | undefined, metrics?: Counters, extra: unknown[] = []): ProcessSample[] {
  const at = Date.parse(timestamp);
  if (!Number.isFinite(at) || !metrics) return [];
  const prev = history.at(-1);
  const cpu = count(metrics.cpu_nanoseconds), memory = count(metrics.memory_bytes);
  const ms = prev ? at - prev.at : 0;
  // A counter delta is valid only for one uninterrupted process lifetime.
  const continuous = !!generation && generation === prev?.generation && ms > 0 && ms <= 300000 &&
    (cpu === null || prev.cpu === null || cpu >= prev.cpu);
  const usage = continuous && ms >= 1000 && cpu !== null && prev.cpu !== null ? (cpu - prev.cpu) / (ms * 10000) : null;
  return [...(continuous ? history.slice(-59) : []), {
    at, generation, cpu, values: [memory === null ? null : memory / 1048576, usage, count(metrics.tasks), ...extra.map(count)],
  }];
}

export function requestRate(prev: {at: number; generation?: string; requests?: number} | undefined, at: number, generation: string | undefined, total?: number) {
  if (!prev || !generation || prev.generation !== generation) return null;
  const a = count(prev.requests), b = count(total), elapsed = (at - prev.at) / 1000;
  return a !== null && b !== null && b >= a && elapsed >= 1 && elapsed <= 300 ? (b - a) / elapsed : null;
}

export function sampleCSV(columns: readonly Column[], samples: Sample[]) {
  const header = ["UTC", ...columns.map(([label,unit]) => label + " (" + unit + ")")];
  return [header.join(","), ...samples.filter(row => Number.isFinite(row.at)).map(row =>
    [new Date(row.at).toISOString(), ...row.values.map(v => v !== null && Number.isFinite(v) ? +v.toFixed(4) : "")].join(",")
  )].join("\r\n");
}

export const logLevels = ["全部", "error", "warn", "crit", "alert", "emerg", "其他"] as const;
export type LogLevel = typeof logLevels[number];
export function nginxLogRows(content: string, keyword: string) {
  const term = keyword.trim().toLowerCase();
  const rows = content.split(/\r?\n/).filter(line => line && line.toLowerCase().includes(term));
  return rows.map(line => {
    const match = /^(?:\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d\s+)?\[(error|warn|crit|alert|emerg)\]/.exec(line);
    return {line, level: (match?.[1] ?? "其他") as LogLevel};
  });
}
