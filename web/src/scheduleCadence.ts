export type ScheduleCadence = {
  schedule_type: "hourly" | "daily" | "weekly" | "monthly";
  minute: number;
  hour: number;
  weekday: number;
  day_of_month?: number;
};
export const weekdayLabels = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"];
export function scheduleText(item: ScheduleCadence): string {
  const minute = String(item.minute).padStart(2, "0");
  if (item.schedule_type === "hourly") return `每小时 ${minute} 分`;
  const time = `${String(item.hour).padStart(2, "0")}:${minute}`;
  if (item.schedule_type === "monthly") return `每月 ${item.day_of_month} 日 ${time}`;
  if (item.schedule_type === "weekly") return `每${weekdayLabels[item.weekday]} ${time}`;
  return `每天 ${time}`;
}
export function scheduleCron(item: ScheduleCadence): string {
  if (item.schedule_type === "hourly") return `${item.minute} * * * *`;
  if (item.schedule_type === "monthly") return `${item.minute} ${item.hour} ${item.day_of_month} * *`;
  if (item.schedule_type === "weekly") return `${item.minute} ${item.hour} * * ${item.weekday}`;
  return `${item.minute} ${item.hour} * * *`;
}
export function schedulePayload<T extends ScheduleCadence>(item: T): T {
  return { ...item, day_of_month: item.schedule_type === "monthly" ? item.day_of_month : 0 };
}
