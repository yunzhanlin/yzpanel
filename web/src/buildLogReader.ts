export interface BuildLogTarget { id: string; kind: string; title: string }
export interface BuildAttempt {
  attempt_id: string; current: boolean; state: string; record_state: string;
  error: string; record_sha256: string; steps: { time: string; message: string }[];
}
export interface BuildLogState {
  target: BuildLogTarget | null; attempts: BuildAttempt[]; selected: string;
  historyLoading: boolean; logLoading: boolean; historyError: string; logError: string;
  content: string; path: string; readAt: number;
}
export const buildAttemptKey = (row: BuildAttempt) => row.attempt_id || "legacy";
export const buildAttemptLabels: Record<string, string> = {
  queued: "等待执行", running: "运行中", succeeded: "已完成", failed: "失败", needs_attention: "待核对",
};
export const emptyBuildLogState = (): BuildLogState => ({ target: null, attempts: [], selected: "", historyLoading: false, logLoading: false, historyError: "", logError: "", content: "", path: "", readAt: 0 });
const idPattern = /^[a-f0-9]{32}$/;
const rawStates = new Set(["queued", "running", "succeeded", "failed"]);

export function readBuildAttempts(value: unknown): BuildAttempt[] {
  if (!Array.isArray(value) || !value.length || value.length > 64) throw new Error("构建历史数量异常，请重新核对");
  const seen = new Set<string>();
  return value.map((row, index) => {
    if (!row || typeof row !== "object" || typeof row.attempt_id !== "string" || (row.attempt_id !== "" && !idPattern.test(row.attempt_id)) ||
      seen.has(row.attempt_id) || row.current !== (index === 0) || !rawStates.has(row.record_state) || typeof row.state !== "string" || !Object.hasOwn(buildAttemptLabels, row.state) ||
      typeof row.error !== "string" || row.error.length > 65536 || typeof row.record_sha256 !== "string" || !/^[a-f0-9]{64}$/.test(row.record_sha256) ||
      !Array.isArray(row.steps) || row.steps.length > 128 || row.steps.some((s: unknown) => !s || typeof s !== "object" ||
        typeof (s as Record<string, unknown>).time !== "string" || typeof (s as Record<string, unknown>).message !== "string")) {
      throw new Error("构建历史身份或状态无法核对，未显示其它记录");
    }
    seen.add(row.attempt_id);
    return { attempt_id: row.attempt_id, current: row.current, state: row.state, record_state: row.record_state,
      error: row.error, record_sha256: row.record_sha256, steps: row.steps.map((s: { time: string; message: string }) => ({ time: s.time, message: s.message })) };
  });
}

// Each history read and each explicit log selection has its own generation.
// A slow reply must never display another job/attempt or resurrect a closed view.
export function createBuildLogReader(api: <T>(path: string) => Promise<T>, changed: (state: BuildLogState) => void) {
  let state = emptyBuildLogState(), generation = 0, logGeneration = 0;
  const set = (patch: Partial<BuildLogState>) => { state = { ...state, ...patch }; changed(state); };
  const errorText = (error: unknown) => error instanceof Error ? error.message : "读取失败，请稍后刷新";

  async function select(key: string): Promise<void> {
    if (!state.target || state.historyLoading || !state.attempts.some(row => buildAttemptKey(row) === key)) return;
    const job = state.target.id, epoch = generation, request = ++logGeneration;
    set({ selected: key, logLoading: true, logError: "", content: "", path: "", readAt: 0 });
    try {
      // Always bind the exact attempt, including legacy. An omitted query
      // could follow a concurrent retry and mix its log with the old summary.
      const result = await api<{ content: string; path: string }>(`/jobs/${job}/log?attempt=${key}`);
      if (epoch !== generation || request !== logGeneration) return;
      if (!result || typeof result.content !== "string" || result.content.length > 128 * 1024 || typeof result.path !== "string") {
        throw new Error("构建日志响应无法核对");
      }
      set({ content: result.content, path: result.path, readAt: Date.now() });
    } catch (error) {
      if (epoch === generation && request === logGeneration) set({ logError: errorText(error), content: "", path: "", readAt: 0 });
    } finally {
      if (epoch === generation && request === logGeneration) set({ logLoading: false });
    }
  }

  async function refresh(): Promise<void> {
    if (!state.target) return;
    const job = state.target.id, selected = state.selected, epoch = ++generation;
    logGeneration++;
    set({ historyLoading: true, logLoading: false, historyError: "", logError: "", content: "", path: "", readAt: 0 });
    try {
      const value = await api<unknown>(`/jobs/${job}/attempts`);
      if (epoch !== generation) return;
      const attempts = readBuildAttempts(value);
      const key = attempts.some(row => buildAttemptKey(row) === selected) ? selected : buildAttemptKey(attempts[0]);
      set({ attempts, selected: key, historyLoading: false });
      await select(key);
    } catch (error) {
      if (epoch === generation) set({ attempts: [], selected: "", historyError: errorText(error), historyLoading: false, logLoading: false, content: "", path: "", readAt: 0 });
    }
  }

  function close(): void {
    generation++; logGeneration++; state = emptyBuildLogState(); changed(state);
  }
  async function open(target: BuildLogTarget): Promise<void> {
    close();
    if (!idPattern.test(target.id) || !["install_runtime", "install_php_extension"].includes(target.kind)) {
      set({ historyError: "该任务没有原生构建历史" }); return;
    }
    set({ target: { ...target } }); await refresh();
  }
  return { get state() { return state; }, open, close, refresh, select };
}
