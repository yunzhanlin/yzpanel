export type StatisticsPeriod = "7" | "30" | "custom";

export interface ScheduleStatisticsQuery {
  period: StatisticsPeriod;
  timezone: string;
  from?: string;
  to?: string;
}

export interface ScheduleStatistics {
  period: StatisticsPeriod;
  timezone: string;
  from: number;
  to_exclusive: number;
  as_of: number;
  total: number;
  succeeded: number;
  failed: number;
  skipped: number;
  today_started: number;
  failed_last_7_days: number;
}

export function scheduleStatisticsPath(query: ScheduleStatisticsQuery): string {
  const parameters = new URLSearchParams({ period: query.period, timezone: query.timezone });
  if (query.period === "custom") {
    parameters.set("from", query.from || "");
    parameters.set("to", query.to || "");
  }
  return `/schedules/statistics?${parameters}`;
}

export function checkedScheduleStatistics(value: ScheduleStatistics, query: ScheduleStatisticsQuery): ScheduleStatistics {
  const counts = [value?.total, value?.succeeded, value?.failed, value?.skipped, value?.today_started, value?.failed_last_7_days];
  if (!value || value.period !== query.period || value.timezone !== query.timezone ||
      counts.some(count => !Number.isSafeInteger(count) || count < 0) ||
      value.total !== value.succeeded + value.failed + value.skipped ||
      !Number.isSafeInteger(value.from) || !Number.isSafeInteger(value.to_exclusive) ||
      value.to_exclusive <= value.from || !Number.isSafeInteger(value.as_of) || value.as_of <= 0) {
    throw new Error("统计响应不完整，请刷新后重试");
  }
  return value;
}

export function statisticsCalendarDate(milliseconds: number, timezone: string): string {
  const parts = new Intl.DateTimeFormat("en-CA", { timeZone: timezone, year: "numeric", month: "2-digit", day: "2-digit" }).formatToParts(milliseconds);
  const field = (name: string) => parts.find(part => part.type === name)?.value || "";
  return `${field("year")}-${field("month")}-${field("day")}`;
}

export function calendarDateOffset(date: string, days: number): string {
  const value = new Date(`${date}T12:00:00Z`);
  value.setUTCDate(value.getUTCDate() + days);
  return value.toISOString().slice(0, 10);
}
