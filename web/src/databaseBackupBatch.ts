export interface BackupBatchTarget {
  id: string;
  server_id: string;
  name: string;
  revision: number;
}
export interface BackupBatchItem {
  target: BackupBatchTarget;
  request_key: string;
  state: "pending" | "submitting" | "unknown" | "blocked" | "registered";
  job_id: string;
  error: string;
}
export interface BackupBatch {
  format: 1;
  id: string;
  actor: string;
  created_at: string;
  closed: boolean;
  items: BackupBatchItem[];
}
const id = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{32}$/.test(v);
const key = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v);
function target(v: BackupBatchTarget): boolean {
  return !!v && id(v.id) && id(v.server_id) && typeof v.name === "string" && /^[a-z][a-z0-9_]{0,31}$/.test(v.name) && Number.isSafeInteger(v.revision) && v.revision >= 1;
}
export function sameBackupTarget(a: BackupBatchTarget, b: BackupBatchTarget): boolean {
  return a.id === b.id && a.server_id === b.server_id && a.name === b.name && a.revision === b.revision;
}
export function parseBackupBatch(raw: string, actor: string): BackupBatch {
  if (raw.length > 256 * 1024) throw new Error("本页备份请求记录超过大小限制，请保留原记录");
  const value = JSON.parse(raw) as BackupBatch;
  if (!value || value.format !== 1 || !key(value.id) || value.actor !== actor || typeof actor !== "string" || !actor || actor.length > 80 || !Number.isFinite(Date.parse(value.created_at)) || typeof value.closed !== "boolean" || !Array.isArray(value.items) || !value.items.length || value.items.length > 100 ||
      value.items.some(item => !item || !target(item.target) || !key(item.request_key) || !["pending", "submitting", "unknown", "blocked", "registered"].includes(item.state) || typeof item.error !== "string" || item.error.length > 300 || (item.state === "registered" ? !id(item.job_id) : item.job_id !== "")) ||
      new Set(value.items.map(item => item.target.id)).size !== value.items.length || new Set(value.items.map(item => item.request_key)).size !== value.items.length)
    throw new Error("本页备份请求记录不可核对，未替换原编号");
  // Return a copy, without treating later storage changes as dispatch authority.
  return value;
}
export function newBackupBatch(actor: string, targets: readonly BackupBatchTarget[], randomKey: () => string): BackupBatch {
  const batch: BackupBatch = {format: 1, id: randomKey(), actor, created_at: new Date().toISOString(), closed: false,
    items: targets.map(t => ({target: {...t}, request_key: randomKey(), state: "pending", job_id: "", error: ""}))};
  return parseBackupBatch(JSON.stringify(batch), actor);
}
export function backupBatchUnfinished(batch: BackupBatch): boolean {
  return !batch.closed && batch.items.some(item => item.state !== "registered");
}
export interface BackupBatchDispatch {
  save: (batch: BackupBatch) => void;
  eligible: () => readonly BackupBatchTarget[];
  request: (target: Readonly<BackupBatchTarget>, requestKey: string) => Promise<unknown>;
  active: () => boolean;
  changed: () => void;
}

// Only a deliberate user action calls this function. Reloading or reading a
// local journal never dispatches a request. Each uncertain POST retains its
// original key so Core can return its original job/archive on explicit retry.
export async function dispatchBackupBatch(batch: BackupBatch, io: BackupBatchDispatch): Promise<void> {
  if (batch.closed) throw new Error("本批已结束，不会继续提交");
  parseBackupBatch(JSON.stringify(batch), batch.actor);
  const items = batch.items.map(item => ({item, original: {...item.target}, requestKey: item.request_key}));
  for (const {item, original, requestKey} of items) {
    if (!io.active()) return;
    if (item.state === "registered") continue;
    if (!io.eligible().some(current => sameBackupTarget(current, original))) {
      item.state = "blocked"; item.error = "数据库状态或修订已改变，请刷新核对原库后再继续";
      io.save(batch); io.changed(); return;
    }
    if (!sameBackupTarget(item.target, original) || item.request_key !== requestKey) throw new Error("本批原请求身份发生变化，未提交");
    item.state = "submitting"; item.error = "";
    io.save(batch); // Must succeed before any write is sent.
    io.changed();
    let reply: unknown;
    try { reply = await io.request(Object.freeze({...original}), requestKey); }
    catch (error) {
      item.state = "unknown"; item.error = error instanceof Error ? error.message.slice(0, 300) : "提交回复尚未确认";
      io.save(batch); io.changed(); return;
    }
    const jobID = (reply as {job_id?: unknown} | null)?.job_id;
    if (!id(jobID)) {
      item.state = "unknown"; item.error = "提交回执任务编号不可核对，请保留原请求编号";
      io.save(batch); io.changed(); return;
    }
    if (!sameBackupTarget(item.target, original) || item.request_key !== requestKey) throw new Error("本批原请求身份发生变化，请保留已发出的请求");
    item.state = "registered"; item.job_id = jobID; item.error = "";
    // If this save fails, stop. The previous submitting record and same key
    // remain sufficient for an explicit later Core idempotency lookup/submit.
    io.save(batch); io.changed();
  }
}
