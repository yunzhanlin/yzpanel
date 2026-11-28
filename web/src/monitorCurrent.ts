import type { MonitorHistoryPoint } from "./monitorHistory";

// Use the server's response clock plus monotonic elapsed time. Chart bucket
// averages and a browser clock set to a different date cannot become "current".
export function monitorSampleFresh(
  point: MonitorHistoryPoint | null | undefined,
  generatedAt: string,
  elapsedMillis: number,
): boolean {
  const generated = Date.parse(generatedAt);
  if (
    !point ||
    !Number.isFinite(generated) ||
    !Number.isFinite(elapsedMillis) ||
    elapsedMillis < 0
  )
    return false;
  const age = (generated + elapsedMillis) / 1000 - point.sampled_at;
  return Number.isFinite(age) && age >= -30 && age <= 45;
}
export function monitorCurrentValue(
  point: MonitorHistoryPoint | null | undefined,
  key: keyof MonitorHistoryPoint,
  generatedAt: string,
  elapsedMillis: number,
): number | null {
  if (!point || !monitorSampleFresh(point, generatedAt, elapsedMillis))
    return null;
  const value = point[key];
  return point.samples > point.failures &&
    typeof value === "number" &&
    Number.isFinite(value) &&
    value >= 0
    ? value
    : null;
}
export function monitorMetricValue(metric: string, value: number): string {
  if (metric === "load") return value.toFixed(2);
  if (metric === "tcp")
    return Math.round(value).toLocaleString("zh-CN") + " 个";
  if (["cpu", "memory", "disk", "disk_io", "network"].includes(metric))
    return value.toFixed(1) + "%";
  return value ? "异常" : "正常";
}
