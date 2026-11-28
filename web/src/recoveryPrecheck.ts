export type PrecheckFreshness = "fresh" | "expired" | "future" | "unknown";

// Age the receipt from the server's response clock and monotonic elapsed time.
// A changed or inaccurate browser wall clock must not extend the 15-minute window.
export function precheckFreshness(
  checkedAt: string | undefined,
  serverTime: string | undefined,
  elapsedMilliseconds: number,
): PrecheckFreshness {
  const checked = Date.parse(checkedAt || "");
  const server = Date.parse(serverTime || "");
  if (!Number.isFinite(checked) || !Number.isFinite(server) ||
      !Number.isFinite(elapsedMilliseconds) || elapsedMilliseconds < 0)
    return "unknown";
  const age = server + elapsedMilliseconds - checked;
  if (age < -30_000) return "future";
  return age > 15 * 60_000 ? "expired" : "fresh";
}

export function precheckCanExecute(
  ready: boolean | undefined,
  freshness: PrecheckFreshness,
): boolean {
  // Old API versions do not expose a server clock. Preserve their existing
  // execution contract: the server still validates age and target state.
  return ready === true && freshness !== "expired" && freshness !== "future";
}
