import { csvRecords } from "./csvRecords.ts";

export interface IDSAlertPage {
  start: string;
  end: string;
  search: string;
  severity: number;
  count: number;
  limit: number;
  offset: number;
  hasMore: boolean;
}

function utc(value: unknown): string | undefined {
  if (value === "" || value === undefined || value === null) return "";
  if (typeof value !== "string" && !(value instanceof Date)) return;
  const instant = new Date(value);
  return Number.isFinite(instant.getTime()) ? instant.toISOString() : undefined;
}

export function idsAlertPage(report: Record<string, any> | undefined): IDSAlertPage | undefined {
  const events = report?.events, query = events?.query;
  if (!query || !Array.isArray(events.alerts)) return;
  const start = utc(query.from_time), end = utc(query.to_time);
  if (typeof query.from_time !== "string" || typeof query.to_time !== "string" ||
      start === undefined || end === undefined || start && end && end < start ||
      typeof query.search !== "string" || new TextEncoder().encode(query.search).length > 128 ||
      !Number.isInteger(query.severity) || query.severity < 0 || query.severity > 4 ||
      !Number.isInteger(events.limit) || events.limit < 1 || events.limit > 200 ||
      !Number.isInteger(events.offset) || events.offset < 0 || events.offset > 20000 ||
      events.alerts.length > events.limit || !Number.isInteger(events.matching_alerts) ||
      events.matching_alerts < events.alerts.length || events.matching_alerts > 20000 ||
      typeof events.page_limited !== "boolean") return;
  return {
    start, end, search: query.search, severity: query.severity, count: events.alerts.length,
    limit: events.limit, offset: events.offset, hasMore: events.offset + events.alerts.length < events.matching_alerts,
  };
}

export function idsAlertMatches(page: IDSAlertPage, form: Record<string, unknown>): boolean {
  return page.start === utc(form.from_time) && page.end === utc(form.to_time) &&
    page.search === (form.search ?? "") && String(page.severity || "") === String(form.severity ?? "") &&
    page.limit === (form.limit || 50) && page.offset === (form.offset ?? 0);
}

const alertColumns = ["时间（UTC）", "等级", "规则 ID", "检测指标", "类别", "源 IP", "源端口", "目标 IP", "目标端口", "协议", "事件动作"];
const alertProtocols = new Set(["TCP", "UDP", "ICMP", "ICMPv6", "SCTP"]);
const alertActions = new Set(["allowed", "blocked", "drop", "rejected"]);

function integerInRange(value: unknown, min: number, max: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= min && value <= max;
}

export function idsAlertSeverityCounts(report: Record<string, any> | undefined):
    { total: number; partial: boolean; rows: { severity: number; count: number }[] } | undefined {
  const events = report?.events;
  if (!idsAlertPage(report) || typeof events.partial !== "boolean" ||
      !events.severity_counts || typeof events.severity_counts !== "object" || Array.isArray(events.severity_counts)) return;

  const entries = Object.entries(events.severity_counts);
  if (!entries.every(([key, count]) => /^[1-4]$/.test(key) && integerInRange(count, 0, events.matching_alerts))) return;

  const total = events.matching_alerts;
  const rows = [1, 2, 3, 4].map(severity => ({ severity, count: events.severity_counts[severity] ?? 0 }));
  if (rows.reduce((sum, row) => sum + row.count, 0) !== total ||
      events.query.severity > 0 && rows.some(row => row.severity !== events.query.severity && row.count !== 0)) return;
  return { total, partial: events.partial, rows };
}

function isAlertText(value: unknown, limit: number, emptyAllowed = false): value is string {
  return typeof value === "string" && (emptyAllowed || value.length > 0) &&
    new TextEncoder().encode(value).length <= limit && !/\p{Cc}/u.test(value);
}

export function idsAlertCsv(report: Record<string, any> | undefined, form: Record<string, unknown>):
    { text: string; offset: number; partial: boolean } | undefined {
  const page = idsAlertPage(report);
  const events = report?.events;
  if (!page || page.count === 0 || !idsAlertMatches(page, form) || typeof events.partial !== "boolean") return;

  const records: string[][] = [];
  for (const row of events.alerts) {
    if (!row || typeof row !== "object") return;
    const { timestamp, severity, signature_id, signature, category, source_ip, source_port,
      destination_ip, destination_port, protocol, action } = row;
    const instant = typeof timestamp === "string" && timestamp.endsWith("Z") ? utc(timestamp) : undefined;
    if (!instant || page.start && instant < page.start || page.end && instant > page.end ||
        !integerInRange(severity, 1, 4) || page.severity && severity !== page.severity ||
        !integerInRange(signature_id, 1, 0xffffffff) || !isAlertText(signature, 256) || !isAlertText(category, 128, true) ||
        typeof source_ip !== "string" || !/^[0-9a-f:.]{2,45}$/i.test(source_ip) ||
        typeof destination_ip !== "string" || !/^[0-9a-f:.]{2,45}$/i.test(destination_ip) ||
        !integerInRange(source_port, 0, 65535) || !integerInRange(destination_port, 0, 65535) ||
        !alertProtocols.has(protocol) || !alertActions.has(action)) return;
    records.push([timestamp, String(severity), String(signature_id), signature, category, source_ip,
      String(source_port), destination_ip, String(destination_port), protocol, action]);
  }
  return { text: csvRecords(alertColumns, records), offset: page.offset, partial: events.partial };
}
