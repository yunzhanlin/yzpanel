export interface RecoveryProgressLink {
  id: string;
  snapshot_sha256: string;
  token: string;
}
export function recoveryProgressStoragePrefix(entry: string): string {
  if (entry !== "" && !/^\/(?:[A-Za-z0-9]{8,10}|[a-f0-9]{32,64})$/.test(entry)) throw Error("面板入口不可核对");
  return `panel:${entry}:recovery-progress:v1:`;
}
const id = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{32}$/.test(v);
const sha = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
function validLink(v: RecoveryProgressLink): boolean {
  return object(v) && Object.keys(v).length === 3 && Object.keys(v).every(k => ["id","snapshot_sha256","token"].includes(k)) && id(v.id) && sha(v.snapshot_sha256) && sha(v.token);
}
export function readRecoveryProgressLinks(raw: string, actor: string): RecoveryProgressLink[] {
  if (raw.length > 32768) throw Error("恢复进度记录过大，未替换原链接");
  const v = JSON.parse(raw) as {format: number; actor: string; links: RecoveryProgressLink[]};
  if (!object(v) || Object.keys(v).length !== 3 || Object.keys(v).some(k => !["format","actor","links"].includes(k)) || v.format !== 1 ||
      typeof actor !== "string" || !actor || actor.length > 80 || v.actor !== actor || !Array.isArray(v.links) || v.links.length > 50 ||
      !v.links.every(validLink) || new Set(v.links.map(x=>x.id)).size !== v.links.length || new Set(v.links.map(x=>x.token)).size !== v.links.length) {
    throw Error("恢复进度记录不可核对，原链接未替换");
  }
  return v.links;
}
export function encodeRecoveryProgressLinks(links: readonly RecoveryProgressLink[], actor: string): string {
  const raw = JSON.stringify({format:1, actor, links});
  readRecoveryProgressLinks(raw, actor);
  return raw;
}
export function bindRecoveryProgressLink(links: RecoveryProgressLink[], actor: string, originalID: string, snapshotSHA: string, token: ()=>string): {links: RecoveryProgressLink[]; link: RecoveryProgressLink} {
  encodeRecoveryProgressLinks(links, actor);
  if (!id(originalID) || !sha(snapshotSHA)) throw Error("原任务或集合摘要不可核对");
  const original = links.find(x=>x.id===originalID);
  if (original) {
    if (original.snapshot_sha256 !== snapshotSHA) throw Error("原恢复任务的集合摘要已变化，请保留原进度链接");
    return {links, link:original};
  }
  if (links.length >= 50) throw Error("本标签页已有50份原进度记录，请保留并核对已有链接，未覆盖记录");
  const link = {id:originalID, snapshot_sha256:snapshotSHA, token:token()};
  const next = [...links, link];
  encodeRecoveryProgressLinks(next, actor);
  return {links:next, link};
}
export function recoveryProgressPath(link: RecoveryProgressLink): string {
  if (!validLink(link)) throw Error("原进度链接身份不可核对");
  return `/_recovery/${link.id}/${link.token}`;
}
// This retains a read-only progress capability, not a password, a successful
// launch claim, or authority to bypass fresh prechecks. Only an explicit user
// confirmation invokes post; loading this journal never submits anything.
export async function dispatchRecoveryExecution(link: RecoveryProgressLink, checkedAt: string, passphrase: string, io: {
  active: ()=>boolean;
  save: ()=>void;
  post: (body: {confirm_id:string; snapshot_sha256:string; precheck_checked_at:string; progress_token:string; passphrase:string})=>Promise<unknown>;
}): Promise<{id:string;state:string} | undefined> {
  const bytes = new TextEncoder().encode(passphrase).length;
  if (!validLink(link) || typeof checkedAt !== "string" || checkedAt.length > 64 || !Number.isFinite(Date.parse(checkedAt)) || bytes < 12 || bytes > 256) throw Error("原恢复任务、预检或密码格式不可核对");
  if (!io.active()) return;
  const original = JSON.stringify(link);
  const body = {confirm_id:link.id, snapshot_sha256:link.snapshot_sha256, precheck_checked_at:checkedAt, progress_token:link.token, passphrase};
  io.save();
  if (!io.active()) return;
  if (JSON.stringify(link) !== original) throw Error("原恢复链接在保存时改变，未提交恢复");
  const value = await io.post(body);
  if (!io.active()) return;
  if (JSON.stringify(link) !== original) throw Error("原恢复链接已改变，请核对原任务");
  const status = value as {id:string;state:string} | null;
  if (!status || status.id !== link.id || !["queued","authenticating","running","needs_attention","complete"].includes(status.state)) throw Error("原恢复进度身份不可核对，请保留任务链接");
  return {id:status.id,state:status.state};
}
