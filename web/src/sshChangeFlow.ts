export interface SSHSettings {
  ports: number[];
  password_authentication: "yes" | "no";
  pubkey_authentication: "yes" | "no";
  permit_root_login:
    "yes" | "no" | "prohibit-password" | "forced-commands-only";
  max_auth_tries: number;
}
export interface SSHIntent {
  id: string;
  source_revision: string;
  settings: SSHSettings;
}
export interface SSHChange {
  id?: string;
  phase: string;
  pending: boolean;
  owned: boolean;
  proof_ready: boolean;
  settings?: SSHSettings;
  source_revision?: string;
  deadline?: number;
  confirmation_command?: string;
  updated_at?: string;
}
const fields = [
  "ports",
  "password_authentication",
  "pubkey_authentication",
  "permit_root_login",
  "max_auth_tries",
];
const id = (s: unknown): s is string =>
  typeof s === "string" && /^[a-f0-9]{32}$/.test(s);
const revision = (s: unknown): s is string =>
  typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
export function normalizeSSHSettings(value: unknown): SSHSettings {
  if (
    !value ||
    typeof value !== "object" ||
    Object.keys(value).length !== 5 ||
    !Object.keys(value).every((x) => fields.includes(x))
  )
    throw new Error("SSH 设置字段不完整或包含不支持的内容");
  const v = value as SSHSettings;
  if (
    !Array.isArray(v.ports) ||
    v.ports.length < 1 ||
    v.ports.length > 8 ||
    v.ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535) ||
    new Set(v.ports).size !== v.ports.length
  )
    throw new Error("请输入 1–8 个不同的有效 SSH 端口");
  if (
    !["yes", "no"].includes(v.password_authentication) ||
    !["yes", "no"].includes(v.pubkey_authentication) ||
    (v.password_authentication === "no" && v.pubkey_authentication === "no")
  )
    throw new Error("密码与公钥认证不能同时关闭");
  if (
    !["yes", "no", "prohibit-password", "forced-commands-only"].includes(
      v.permit_root_login,
    ) ||
    !Number.isInteger(v.max_auth_tries) ||
    v.max_auth_tries < 1 ||
    v.max_auth_tries > 20
  )
    throw new Error("root 策略或最大认证次数无效");
  return {
    ports: [...v.ports].sort((a, b) => a - b),
    password_authentication: v.password_authentication,
    pubkey_authentication: v.pubkey_authentication,
    permit_root_login: v.permit_root_login,
    max_auth_tries: v.max_auth_tries,
  };
}
export function parseSSHIntent(raw: string | null): SSHIntent | undefined {
  if (!raw || raw.length > 4096) return;
  try {
    const v = JSON.parse(raw);
    if (
      !v ||
      Object.keys(v).length !== 3 ||
      !Object.keys(v).every((x) =>
        ["id", "settings", "source_revision"].includes(x),
      ) ||
      !id(v.id) ||
      !revision(v.source_revision)
    )
      return;
    return {
      id: v.id,
      settings: normalizeSSHSettings(v.settings),
      source_revision: v.source_revision,
    };
  } catch {
    return;
  }
}
export function sshSettingsEqual(a: SSHSettings, b: SSHSettings) {
  return (
    JSON.stringify(normalizeSSHSettings(a)) ===
    JSON.stringify(normalizeSSHSettings(b))
  );
}
export function checkedSSHChange(
  value: unknown,
  intent?: SSHIntent,
): SSHChange {
  const v = value as SSHChange;
  if (
    !v ||
    typeof v.pending !== "boolean" ||
    typeof v.owned !== "boolean" ||
    typeof v.proof_ready !== "boolean"
  )
    throw new Error("SSH 状态响应无法核对");
  if (
    v.phase === "none" &&
    !v.pending &&
    !v.id &&
    !intent &&
    !v.owned &&
    !v.proof_ready &&
    !v.settings &&
    !v.source_revision &&
    !v.deadline &&
    !v.confirmation_command
  )
    return v;
  if (
    !id(v.id) ||
    !revision(v.source_revision) ||
    !v.settings ||
    ![
      "reserved",
      "prepared",
      "applying",
      "pending_login",
      "committing",
      "committed",
      "rolling_back",
      "rolled_back",
      "needs_attention",
    ].includes(v.phase)
  )
    throw new Error("SSH 变更标识、阶段或来源无效");
  const normalized = normalizeSSHSettings(v.settings);
  if (v.phase === "reserved" && v.proof_ready)
    throw new Error("尚未执行的请求不能有新连接证明");
  if (
    v.pending !== !["committed", "rolled_back"].includes(v.phase) ||
    (v.phase !== "reserved" &&
      (!Number.isInteger(v.deadline) || (v.deadline || 0) <= 0)) ||
    (v.phase === "committed" && !v.proof_ready)
  )
    throw new Error("SSH 变更阶段或新连接证明不符");
  if (
    intent &&
    (v.id !== intent.id ||
      !v.owned ||
      v.source_revision !== intent.source_revision ||
      !sshSettingsEqual(normalized, intent.settings))
  )
    throw new Error("SSH 响应没有绑定当前操作者的原请求");
  const fixed = `sudo /opt/panel/current/bin/panel-executor --ssh-confirm-login ${v.id}`;
  if (
    v.confirmation_command &&
    (v.confirmation_command !== fixed ||
      v.phase !== "pending_login" ||
      !v.owned)
  )
    throw new Error("SSH 连接确认命令无法核对");
  return { ...v, settings: normalized };
}
export const canConfirmSSH = (
  v: SSHChange | undefined,
  known: boolean,
  now: number,
) =>
  !!v &&
  known &&
  v.owned &&
  v.phase === "pending_login" &&
  v.proof_ready &&
  (v.deadline || 0) > now;
export const canRollbackSSH = (v: SSHChange | undefined, known: boolean) =>
  !!v && known && v.owned && v.pending && v.phase !== "reserved";
