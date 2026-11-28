export interface HardeningCheck {
  key: string;
  expected: string;
  actual: string | null;
  state: string;
  detail?: string;
}

export interface HardeningChecks {
  profile: string;
  checked_at: string;
  items: HardeningCheck[];
  detail?: string;
}

const numericValue = (value: unknown): value is string =>
  typeof value === "string" && /^(0|[1-9][0-9]{0,9})$/.test(value) && Number(value) <= 4294967295;

// A legacy/malformed response must not turn a missing value into a green zero.
export function presentHardeningCheck(row: HardeningCheck) {
  const expected = numericValue(row.expected) ? row.expected : "—";
  if (row.state === "read_error") return { actual: "—", expected, label: "读取失败", type: "danger" as const };
  if (!numericValue(row.actual) || !numericValue(row.expected) || !["match", "mismatch"].includes(row.state)) {
    return { actual: "—", expected, label: "未知", type: "info" as const };
  }
  if (row.state === "match" && row.actual === row.expected) return { actual: row.actual, expected, label: "匹配", type: "success" as const };
  if (row.state === "mismatch" && row.actual !== row.expected) return { actual: row.actual, expected, label: "偏差", type: "warning" as const };
  return { actual: row.actual, expected, label: "未知", type: "info" as const };
}
