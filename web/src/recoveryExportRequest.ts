export interface RecoveryExportRequest {
  format: 1;
  actor: string;
  key: string;
  snapshot_id: string;
  native_waf: boolean;
  state: "prepared" | "unknown" | "registered";
  export_id: string;
  closed: boolean;
}

export interface RecoveryExportReply {
  id: string;
  backup: {id: string};
  native_waf: boolean;
  state: string;
}

const id = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{32}$/.test(v);
const key = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v);
const plain = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

export function readRecoveryExportRequest(raw: string, actor: string): RecoveryExportRequest {
  if (raw.length > 4096) throw Error("恢复集合原请求记录过大，未生成替代编号");
  const v = JSON.parse(raw) as RecoveryExportRequest;
  if (!plain(v) || Object.keys(v).length !== 8 || Object.keys(v).some(k => ![
    "format", "actor", "key", "snapshot_id", "native_waf", "state", "export_id", "closed",
  ].includes(k)) || v.format !== 1 || typeof actor !== "string" || !actor || actor.length > 80 || v.actor !== actor ||
      !key(v.key) || !id(v.snapshot_id) || typeof v.native_waf !== "boolean" || typeof v.closed !== "boolean" ||
      !["prepared", "unknown", "registered"].includes(v.state) || (v.state === "registered" ? !id(v.export_id) : v.export_id !== "")) {
    throw Error("恢复集合原请求记录不可核对，未生成替代编号");
  }
  return v;
}

export function encodeRecoveryExportRequest(value: RecoveryExportRequest, actor: string): string {
  const raw = JSON.stringify(value);
  readRecoveryExportRequest(raw, actor);
  return raw;
}

export const recoveryExportPending = (value: RecoveryExportRequest | undefined): boolean => !!value && !value.closed && value.state !== "registered";

export async function dispatchRecoveryExport<T extends RecoveryExportReply>(
  value: RecoveryExportRequest,
  passphrase: string,
  io: {
    active: () => boolean;
    save: (value: RecoveryExportRequest) => void;
    post: (body: {snapshot_id: string; native_waf: boolean; passphrase: string}, key: string) => Promise<unknown>;
  },
): Promise<T | undefined> {
  encodeRecoveryExportRequest(value, value.actor);
  if (value.closed || value.state === "registered") throw Error("原请求已结束或已登记，请查看原集合");
  const bytes = new TextEncoder().encode(passphrase).length;
  if (bytes < 12 || bytes > 256) throw Error("原恢复密码长度须为12至256字节");
  if (!io.active()) return;
  const identity = () => JSON.stringify([value.actor, value.key, value.snapshot_id, value.native_waf, value.closed]);
  const original = identity(), requestKey = value.key;
  const body = {snapshot_id: value.snapshot_id, native_waf: value.native_waf, passphrase};
  value.state = "prepared";
  io.save(value); // No credential enters the journal; persistence precedes POST.
  if (!io.active()) return;
  if (identity() !== original) throw Error("恢复集合原请求在保存期间变化，未发送请求");
  try {
    const reply = await io.post(body, requestKey);
    if (!io.active()) return;
    if (identity() !== original) throw Error("恢复集合原请求身份变化，请保留原编号");
    const v = reply as RecoveryExportReply | null;
    if (!v || !id(v.id) || v.backup?.id !== value.snapshot_id || v.native_waf !== value.native_waf ||
        !["reserved", "running", "interrupted", "succeeded", "failed"].includes(v.state)) {
      throw Error("恢复集合回执身份不可核对，请保留原请求编号");
    }
    value.state = "registered";
    value.export_id = v.id;
    io.save(value);
    return v as T;
  } catch (error) {
    if (!io.active()) return;
    if (identity() !== original) throw Error("原请求身份已变化，持久记录保留");
    value.state = "unknown";
    value.export_id = "";
    io.save(value); // If saving fails, the earlier prepared key remains usable.
    throw error;
  }
}
