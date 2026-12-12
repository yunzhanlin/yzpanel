export type SqlSample = {
  server_id: string;
  release_id: string;
  sampled_at: string;
  sample_state: string;
  counters: Record<string, string>;
};
function counter(s: string | undefined) {
  return typeof s === "string" &&
    /^\d+$/.test(s) &&
    Number.isSafeInteger(Number(s))
    ? Number(s)
    : undefined;
}
export function mysqlTrend(prev: SqlSample | undefined, next: SqlSample) {
  if (
    !prev ||
    prev.server_id !== next.server_id ||
    prev.release_id !== next.release_id ||
    prev.sample_state !== "ready" ||
    next.sample_state !== "ready"
  )
    return;
  const elapsed =
    (Date.parse(next.sampled_at) - Date.parse(prev.sampled_at)) / 1000;
  if (!Number.isFinite(elapsed) || elapsed < 1 || elapsed > 300) return;
  const delta = (name: string) => {
    const before = counter(prev.counters[name]),
      after = counter(next.counters[name]);
    return before !== undefined && after !== undefined && after >= before
      ? after - before
      : undefined;
  };
  const uptime = delta("uptime"),
    queries = delta("queries");
  if (
    queries === undefined ||
    uptime === undefined ||
    Math.abs(uptime - elapsed) > 2
  )
    return;
  return {
    elapsed,
    qps: queries / elapsed,
    slow: delta("slow_queries"),
    aborted: delta("aborted_connects"),
  };
}
export function parseSlowQueries(log: string) {
  return log.split(/(?=^# Time: )/m).flatMap((block) => {
    const time = block.match(/^# Time: ([^\r\n]+)/)?.[1];
    const stats = block.match(
      /^# Query_time:\s+(\d+(?:\.\d+)?)[ \t]+Lock_time:\s+(\d+(?:\.\d+)?)[ \t]+Rows_sent:\s+(\d+)[ \t]+Rows_examined:\s+(\d+)/m,
    );
    if (!time || !stats) return [];
    const [duration, lock, sent, examined] = stats.slice(1).map(Number);
    if (![duration, lock, sent, examined].every(Number.isFinite)) return [];
    return [{ time, duration, lock, sent, examined, block }];
  });
}
export function configLines(
  content: string,
  query: string,
  activeOnly: boolean,
) {
  const term = query.trim().toLowerCase();
  return content
    .split("\n")
    .map((line, index) => ({ line, n: index + 1 }))
    .filter(
      ({ line }) =>
        (!activeOnly || !/^\s*(?:$|#|;)/.test(line)) &&
        line.toLowerCase().includes(term),
    );
}
export function nginxCapacity(processes: number, connections: number) {
  if (
    !Number.isInteger(processes) ||
    !Number.isInteger(connections) ||
    processes <= 0 ||
    connections < 16 ||
    connections > 65536
  )
    return;
  const value = processes * connections;
  return Number.isSafeInteger(value) ? value : undefined;
}

// Accept only the two directives for which the executor has transactional writes.
export function parseWorkerDraft(raw: string) {
  const lines = raw
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (lines.length !== 2) return;
  const procs = /^worker_processes\s+(auto|[1-9]\d?);$/.exec(lines[0])?.[1];
  const limit = /^worker_connections\s+([1-9]\d{1,4});$/.exec(lines[1])?.[1];
  if (
    !procs ||
    (procs !== "auto" && Number(procs) > 32) ||
    !limit ||
    Number(limit) < 16 ||
    Number(limit) > 65536
  )
    return;
  return { processes: procs, connections: Number(limit) };
}
