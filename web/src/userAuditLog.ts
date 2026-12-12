export type AuditRead = <T>(
  path: string, method?: string, body?: unknown, idempotencyKey?: string, signal?: AbortSignal,
) => Promise<T>;

export interface AuditEntry {
  id: number;
  actor: string;
  action: string;
  target: string;
  result: string;
  created_at: string;
}
export interface UserAuditPage {
  actor: string;
  entries: AuditEntry[];
  next_before_id: string;
}

export function userAuditPage(value: unknown, actor: string, before: string): UserAuditPage | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return;
  const page = value as UserAuditPage;
  if (page.actor !== actor || !Array.isArray(page.entries) || page.entries.length > 50 ||
      typeof page.next_before_id !== "string") return;
  let upper = before ? Number(before) : Infinity;
  for (const row of page.entries) {
    if (!row || !Number.isSafeInteger(row.id) || row.id <= 0 || row.id >= upper ||
        row.actor !== actor || typeof row.action !== "string" || typeof row.target !== "string" ||
        typeof row.result !== "string" || typeof row.created_at !== "string") return;
    upper = row.id;
  }
  if (page.next_before_id && (page.entries.length !== 50 || page.next_before_id !== String(upper))) return;
  return page;
}
