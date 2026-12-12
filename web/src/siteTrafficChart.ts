export interface SiteTrafficDay {
  date: string;
  bytes: number;
  requests: number;
}

export interface SiteTrafficSite {
  days?: SiteTrafficDay[];
  id: string;
  today_bytes: number;
  today_requests?: number;
  log_available?: boolean;
}

export interface SiteTrafficSummary {
  days: SiteTrafficDay[];
  sites: SiteTrafficSite[];
  partial: boolean;
  updated_at: string;
}

export interface TrafficAxis {
  unit: string;
  divisor: number;
  maximum: number;
  ticks: number[];
}

const byteUnits = ["B", "KB", "MB", "GB", "TB", "PB"];

function validCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

// Reject unusable samples before replacing the last good response. Missing or
// malformed counters must never become a measured zero in the rendered graph.
export function readSiteTrafficDays(value: unknown): SiteTrafficDay[] {
  if (!Array.isArray(value) || value.length > 7) throw new Error("Invalid traffic days");
  let previous = "";
  return value.map((item) => {
    if (!item || typeof item !== "object" || Array.isArray(item)) throw new Error("Invalid traffic day");
    const { date, bytes, requests } = item;
    if (typeof date !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(date) || date <= previous ||
        !Number.isFinite(Date.parse(date + "T00:00:00Z")) ||
        new Date(date + "T00:00:00Z").toISOString().slice(0, 10) !== date ||
        !validCount(bytes) || !validCount(requests)) throw new Error("Invalid traffic sample");
    previous = date;
    return { date, bytes, requests };
  });
}

export function trafficAxis(days: readonly SiteTrafficDay[], field: "bytes" | "requests"): TrafficAxis {
  const maximum = Math.max(0, ...days.map((day) => day[field]));
  if (!validCount(maximum)) throw new Error("Invalid traffic maximum");
  let divisor = 1, unit = field === "bytes" ? "B" : "次";
  if (field === "bytes") {
    let index = 0;
    while (index < byteUnits.length - 1 && maximum / divisor >= 1024) { divisor *= 1024; index++; }
    unit = byteUnits[index];
  } else if (maximum >= 100000000) { divisor = 100000000; unit = "亿次"; }
  else if (maximum >= 10000) { divisor = 10000; unit = "万次"; }
  const rawStep = Math.max(maximum / divisor / 4, 1 / divisor);
  const magnitude = 10 ** Math.floor(Math.log10(rawStep));
  const multiple = [1, 2, 2.5, 5, 10].find((candidate) => candidate * magnitude >= rawStep) ?? 10;
  const step = Math.max(1 / divisor, multiple * magnitude);
  return { unit, divisor, maximum: step * 4, ticks: [4, 3, 2, 1, 0].map((index) => step * index) };
}

export function trafficAxisLabel(value: number): string {
  return value.toLocaleString("zh-CN", { maximumFractionDigits: 6 });
}

export function trafficY(value: number, axis: TrafficAxis): number {
  return 110 - value / axis.divisor / axis.maximum * 96;
}

export function trafficX(index: number, count: number, width: number): number {
  const left = 46, right = Math.max(left, width - 50);
  return count <= 1 ? (left + right) / 2 : left + (right - left) * index / (count - 1);
}

export function formatTrafficBytes(value: number, precision = 2): string {
  if (!validCount(value)) return "—";
  let divisor = 1, index = 0;
  while (index < byteUnits.length - 1 && value / divisor >= 1024) { divisor *= 1024; index++; }
  return `${index ? (value / divisor).toFixed(precision) : value} ${byteUnits[index]}`;
}
