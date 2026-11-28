type Timer = ReturnType<typeof setTimeout>;
interface Timers {
  set(callback: () => void, milliseconds: number): Timer;
  clear(timer: Timer): void;
}

// Schedule after each read settles: a slow server must not accumulate refreshes.
export function createMonitorPoller(
  refresh: () => Promise<unknown>,
  timers: Timers = {
    set: (callback, milliseconds) => setTimeout(callback, milliseconds),
    clear: (timer) => clearTimeout(timer),
  },
) {
  let timer: Timer | undefined;
  let seconds = 0;
  let running = false;
  let disposed = false;
  function schedule() {
    if (disposed || running || !seconds) return;
    timer = timers.set(() => {
      timer = undefined;
      running = true;
      void Promise.resolve()
        .then(refresh)
        .catch(() => {
          // The view reports read errors; keep polling after recovery.
        })
        .finally(() => {
          running = false;
          schedule();
        });
    }, seconds * 1000);
  }
  return {
    setIntervalSeconds(value: number) {
      if (![0, 15, 30, 60].includes(value)) return;
      seconds = value;
      if (timer !== undefined) timers.clear(timer);
      timer = undefined;
      schedule();
    },
    dispose() {
      disposed = true;
      if (timer !== undefined) timers.clear(timer);
      timer = undefined;
    },
  };
}
