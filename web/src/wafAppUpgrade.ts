export const WAF_SHARED_VERSION = "2.6.0";
export const WAF_UPGRADE_NOTICE = "更新会保留已生效的防护配置，并短暂中断现有 Web 连接，请选择合适时间执行。更新失败时会尝试恢复，原任务记录会保留。";
export const WAF_UPGRADE_STORAGE_KEY = "panel-waf-application-upgrade-2.6.0";
export interface WafUpgradeIntent { version: "2.6.0"; key: string; jobID?: string }
type StorageLike = Pick<Storage, "getItem" | "setItem" | "removeItem">;
type API = <T>(path: string, method?: string, body?: unknown, key?: string) => Promise<T>;
const validID = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{32}$/.test(value);

export function wafSharedUpdateAvailable(version: string | undefined, implementation: string, installed: boolean, apache = false) {
  return !apache && installed && implementation === WAF_SHARED_VERSION && ["2.0.1", "2.1.0", "2.1.1", "2.2.0", "2.3.0", "2.4.0", "2.5.0", "2.5.1", "2.5.2"].includes(version || "");
}

export function readWafUpgradeIntent(storage: StorageLike): WafUpgradeIntent | undefined {
  const raw = storage.getItem(WAF_UPGRADE_STORAGE_KEY);
  if (raw === null) return;
  let value: WafUpgradeIntent;
  try { value = JSON.parse(raw); } catch { throw new Error("本地更新跟踪记录无法读取，请先在任务列表核对原更新。"); }
  if (!value || typeof value !== "object" || Array.isArray(value) || value.version !== WAF_SHARED_VERSION || !validID(value.key) || value.jobID !== undefined && !validID(value.jobID) || Object.keys(value).some(key => !["version", "key", "jobID"].includes(key))) {
    throw new Error("本地更新跟踪记录无法核实，请先在任务列表核对原更新。");
  }
  return value;
}

// Persist the idempotency identity before POST. A lost response reuses it;
// once a job is known, refreshing/resuming performs GET only.
export async function ensureWafUpgradeJob(api: API, storage: StorageLike, newKey: () => string): Promise<WafUpgradeIntent> {
  let intent = readWafUpgradeIntent(storage);
  if (!intent) {
    const key = newKey();
    if (!validID(key)) throw new Error("无法生成更新请求标识，未提交任务");
    intent = { version: WAF_SHARED_VERSION, key };
    storage.setItem(WAF_UPGRADE_STORAGE_KEY, JSON.stringify(intent));
  }
  if (intent.jobID) return intent;
  const out = await api<{ job_id: string }>("/software/nginx-waf/update", "POST", {}, intent.key);
  if (!validID(out?.job_id)) throw new Error("更新任务回执无法核实，已保留原请求供继续核对");
  intent = { ...intent, jobID: out.job_id };
  storage.setItem(WAF_UPGRADE_STORAGE_KEY, JSON.stringify(intent));
  return intent;
}

export async function readWafUpgradeJob(api: API, intent: WafUpgradeIntent) {
  if (!validID(intent.jobID)) throw new Error("原更新任务尚未确认");
  const job = await api<{ id: string; kind: string; target_id: string; state: string; error: string }>(`/jobs/${intent.jobID}`);
  if (job.id !== intent.jobID || job.kind !== "software_update" || job.target_id !== "nginx-waf" || !["queued", "running", "succeeded", "failed", "needs_attention", "canceled", "cancelled"].includes(job.state)) {
    throw new Error("原更新任务身份或状态无法核实，未重新提交");
  }
  return job;
}

export function completeWafUpgradeTracking(storage: StorageLike, intent: WafUpgradeIntent) {
  const current = readWafUpgradeIntent(storage);
  if (current?.key === intent.key && current.jobID === intent.jobID) storage.removeItem(WAF_UPGRADE_STORAGE_KEY);
}
