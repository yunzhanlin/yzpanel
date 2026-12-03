export interface ScheduleRunRecord {
  log_cleanup?: boolean;
  id: string;
  schedule_id: string;
  schedule_name: string;
  trigger: "scheduled" | "manual";
  state: "queued" | "running" | "succeeded" | "failed" | "skipped";
  scheduled_for: number;
  started_at?: number;
  finished_at?: number;
  artifact_id?: string;
  error?: string;
  log?: string;
}
const validID = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{32}$/.test(value);
const validTime = (value: unknown) => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
function validRun(value: unknown): value is ScheduleRunRecord {
  const run = value as ScheduleRunRecord;
  return !!run && (run.log_cleanup === undefined || typeof run.log_cleanup === "boolean") && validID(run.id) && validID(run.schedule_id) && typeof run.schedule_name === "string" &&
    ["scheduled", "manual"].includes(run.trigger) && ["queued", "running", "succeeded", "failed", "skipped"].includes(run.state) &&
    validTime(run.scheduled_for) && (run.started_at === undefined || validTime(run.started_at)) &&
    (run.finished_at === undefined || validTime(run.finished_at));
}
export function checkedScheduleLatest(items: { id: string }[], value: unknown): Record<string, ScheduleRunRecord | null> {
  const fail = () => { throw new Error("逐任务执行记录响应不完整，请刷新或更新面板服务后重试"); };
  if (!Array.isArray(items) || !value || typeof value !== "object" || Array.isArray(value)) return fail();
  const ids = new Set(items.map(item => item?.id));
  if (ids.size !== items.length || [...ids].some(id => !validID(id)) || Object.keys(value).length !== ids.size) return fail();
  for (const id of ids) {
    if (!Object.prototype.hasOwnProperty.call(value, id)) return fail();
    const run = (value as Record<string, unknown>)[id];
    if (run !== null && (!validRun(run) || run.schedule_id !== id)) return fail();
  }
  return value as Record<string, ScheduleRunRecord | null>;
}
export function checkedScheduleRuns(value: unknown, scheduleID: string): ScheduleRunRecord[] {
  if (!validID(scheduleID) || !Array.isArray(value) || value.length > 100 ||
      value.some(run => !validRun(run) || run.schedule_id !== scheduleID) ||
      new Set(value.map(run => run.id)).size !== value.length) {
    throw new Error("该任务日志响应不完整，请刷新后重试");
  }
  return value;
}
export function checkedRecentScheduleRuns(value: unknown, order: unknown): ScheduleRunRecord[] {
  if (order !== "submission_desc" || !Array.isArray(value) || value.length > 100 || value.some(run => !validRun(run)) ||
      new Set(value.map(run => run.id)).size !== value.length) throw new Error("近期任务记录响应不完整，请刷新后重试");
  return value;
}
export function checkedScheduleRunPage(value: unknown, scheduleID: string): { runs: ScheduleRunRecord[]; next_before?: string; order: "submission_desc" } {
  const page = value as { runs: unknown; next_before?: unknown; order?: unknown };
  if (!page || page.order !== "submission_desc") throw new Error("任务日志顺序无法确认，请刷新后重试");
  const runs = checkedScheduleRuns(page.runs, scheduleID);
  if (page.next_before !== undefined && (!validID(page.next_before) || runs.length !== 100 || page.next_before !== runs.at(-1)?.id)) {
    throw new Error("任务日志分页信息不完整，请刷新后重试");
  }
  return { runs, order: "submission_desc", ...(typeof page.next_before === "string" ? { next_before: page.next_before } : {}) };
}
