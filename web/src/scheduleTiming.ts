// Unix seconds from the scheduler; never predict execution from a due time.
export function validScheduleTimestamp(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 &&
    Number.isFinite(new Date(value * 1000).getTime());
}

export function scheduleNextRunHint(value: unknown, nowMilliseconds: number): string {
  if (!validScheduleTimestamp(value) || !Number.isSafeInteger(nowMilliseconds) ||
      !Number.isFinite(new Date(nowMilliseconds).getTime())) return "";
  const remaining = value * 1000 - nowMilliseconds;
  if (remaining <= 0) return "已到计划时间";
  if (remaining < 60_000) return "（1 分钟内）";
  if (remaining < 3_600_000) return `（约 ${Math.round(remaining / 60_000)} 分钟）`;
  if (remaining < 86_400_000) return `（约 ${Math.round(remaining / 3_600_000)} 小时）`;
  return `（约 ${Math.round(remaining / 86_400_000)} 天）`;
}
