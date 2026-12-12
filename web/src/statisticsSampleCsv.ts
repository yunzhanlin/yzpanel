import { csvRecords } from "./csvRecords.ts";

export type StatisticsSample = "access" | "errors" | "slow";
const columns = ["站点标识", "请求时间", "IP", "方法", "路径", "状态码", "响应字节", "请求耗时（秒）"];

export function statisticsSampleCsv(
  report: Record<string, unknown> | undefined,
  siteID: string,
  kind: StatisticsSample,
): string | undefined {
  if (!report || report.site_id !== siteID || report.history_persistent !== true) return;
  const samples = report[kind === "access" ? "access_requests" : kind === "errors" ? "error_requests" : "slow_requests"];
  if (!Array.isArray(samples) || samples.length === 0 || samples.length > 100) return;
  const records: string[][] = [];
  for (const sample of samples) {
    if (!sample || typeof sample !== "object") return;
    const { time, ip, method, path, status, bytes, seconds } = sample;
    if (typeof time !== "string" || !Number.isFinite(Date.parse(time)) ||
        typeof ip !== "string" || ip.length > 64 || typeof method !== "string" || method.length > 32 ||
        typeof path !== "string" || path.length > 256 + 1 || path.includes("?") ||
        !Number.isInteger(status) || status < (kind === "errors" ? 400 : 100) || status > 599 ||
        !Number.isSafeInteger(bytes) || bytes < 0 ||
        typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) return;
    records.push([siteID, time, ip, method, path, String(status), String(bytes), String(seconds)]);
  }
  return csvRecords(columns, records);
}
