export interface ScheduleStart {
  started_at?: number;
}

export function countScheduleStartsToday(
  runs: readonly ScheduleStart[],
  nowMilliseconds: number,
  timeZone: string,
): number {
  if (!Number.isFinite(nowMilliseconds) || !Number.isFinite(new Date(nowMilliseconds).getTime())) return 0;
  const day = new Intl.DateTimeFormat("en-CA", {
    timeZone, calendar: "gregory", year: "numeric", month: "2-digit", day: "2-digit",
  });
  const today = day.format(nowMilliseconds);
  return runs.filter(({ started_at: started }) => {
    if (typeof started !== "number" || !Number.isFinite(started) || started <= 0) return false;
    const date = new Date(started * 1000);
    return Number.isFinite(date.getTime()) && day.format(date) === today;
  }).length;
}
