export function terminalSize(cols: number, rows: number) {
  return {
    cols: Math.max(40, Math.min(400, Number.isFinite(cols) ? Math.floor(cols) : 100)),
    rows: Math.max(10, Math.min(200, Number.isFinite(rows) ? Math.floor(rows) : 32)),
  };
}

// Keep a slow resize from overtaking the latest viewport. Intermediate sizes
// waiting behind an in-flight request are obsolete and need not reach the PTY.
export function createTerminalResizeQueue() {
  let revision = 0;
  let pending: Promise<void> = Promise.resolve();
  return {
    send(operation: () => Promise<unknown>, current: () => boolean) {
      const intent = ++revision;
      const result = pending.then(async () => {
        if (intent === revision && current()) await operation();
      });
      pending = result.catch(() => undefined);
      return result;
    },
    idle: () => pending,
  };
}
