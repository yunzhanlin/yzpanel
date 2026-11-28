const activeJobStates = new Set(["queued", "running"]);

interface RefreshJob {
  id: string;
  state: string;
}

// Runtime and software status reads validate real programs and live rules.
// Keep that work out of every five-second summary tick without caching a
// successful health result on the server or delaying an explicit user refresh.
export function createInventoryRefreshGate() {
  let finishedAt: number | null = null;
  let lastReadSucceeded = true;
  return {
    due(now: number) {
      return finishedAt === null || now < finishedAt ||
        now - finishedAt >= (lastReadSucceeded ? 60_000 : 15_000);
    },
    finish(now: number, succeeded: boolean) {
      finishedAt = now;
      lastReadSucceeded = succeeded;
    },
    reset() {
      finishedAt = null;
      lastReadSucceeded = true;
    },
  };
}

// Include jobs first observed after completion, and pending jobs which leave
// the bounded recent-jobs list. Progress messages alone must not trigger a
// costly inventory scan on every tick of a long build.
export function inventoryJobFinished(previous: RefreshJob[], next: RefreshJob[]) {
  if (!previous.length) return false;
  const before = new Map(previous.map(job => [job.id, job.state]));
  const after = new Map(next.map(job => [job.id, job.state]));
  return next.some(job => !activeJobStates.has(job.state) && before.get(job.id) !== job.state) ||
    previous.some(job => activeJobStates.has(job.state) && !after.has(job.id));
}
