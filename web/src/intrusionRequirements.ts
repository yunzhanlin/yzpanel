export interface IntrusionRequirements {
  format: number;
  implementation_version: string;
  checked_at: string;
  state: "passed" | "blocked" | "unknown";
  code: string;
  detail: string;
  migration?: { configuration_checked: boolean; kernel_checked: boolean; startup_checked?: boolean; detail: string };
}

export function validIntrusionRequirements(value: IntrusionRequirements): boolean {
  if (value?.migration !== undefined) {
    const migration = value.migration;
    if (!migration || value.state !== "blocked" || value.code !== "legacy-iptables"
      || typeof migration.configuration_checked !== "boolean" || typeof migration.kernel_checked !== "boolean"
      || (migration.kernel_checked && !migration.configuration_checked)
      || (migration.startup_checked !== undefined && typeof migration.startup_checked !== "boolean")
      || (migration.startup_checked === true && (!migration.configuration_checked || !migration.kernel_checked))
      || typeof migration.detail !== "string" || migration.detail.length === 0 || migration.detail.length > 1024) return false;
  }
  const codes: Record<string, readonly string[]> = { passed: ["supported-runtime"], blocked: ["legacy-iptables", "unsupported-action", "unsupported-fail2ban-version"], unknown: ["unverified", "transaction-unverified"] };
  return value?.format === 1 && ["1.1.0", "1.1.2"].includes(value.implementation_version)
    && Boolean(codes[value.state]?.includes(value.code))
    && typeof value.checked_at === "string" && Number.isFinite(Date.parse(value.checked_at))
    && typeof value.detail === "string" && value.detail.length > 0 && value.detail.length <= 1024;
}
