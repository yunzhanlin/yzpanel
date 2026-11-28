<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";

const props = defineProps<{
  job: { id: string; state: string; updated_at: string };
  api: <T>(path: string, method?: string, body?: unknown, key?: string) => Promise<T>;
}>();
const emit = defineEmits<{ changed: [] }>();
interface Status {
  state: string; request_id?: string; worker_id?: string; latest_worker_id?: string;
  worker_quiescent: boolean;
  recovery: { state: string; outcome?: string; revision?: number; cleanup_state?: string; data_basis?: string };
}
interface Control {
  id: string; state: string; original_error?: string; last_error?: string;
  observation?: Status; completion?: { status: Status; result: { database_status: string } };
}
interface RecordedResult {
  basis: "completed_control"; job_id: string; operation_SHA256: string;
  request_id: string; recorded_at: string; result_state: "succeeded" | "failed";
  outcome: string; revision: number; cleanup_state: "completed" | "not_required";
}
interface View {
  job_id: string; operation_SHA256: string; task_state: string; task_error?: string;
  controls: Control[]; current?: Status; recorded_result?: RecordedResult; status_error?: string; can_start: boolean; can_resume: boolean;
}
interface Intent { request_id: string; operation_SHA256: string; after_worker?: string }
const view = ref<View | null>(null), error = ref(""), submitError = ref(""), submitting = ref(false), proofOpen = ref(false);
const password = ref(""), code = ref(""), intent = ref<Intent | null>(null);
const latest = computed(() => view.value?.controls.at(-1));
const current = computed(() => view.value?.current);
const recorded = computed(() => !current.value ? view.value?.recorded_result : undefined);
const stateNames: Record<string, string> = { pending: "等待核对与处理", interrupted: "工作已停止，等待明确接续", completed: "控制已结案", running: "正在处理", dispatch_unconfirmed: "派发结果待核对", not_dispatched: "尚未派发" };
const outcomeNames: Record<string, string> = { committed: "恢复数据已提交", original_restored: "已回滚到原数据", original_preserved: "原数据保持" };
const workerText = computed(() => current.value?.recovery.data_basis === "original_job_result" ? "未启动独立恢复工作" : current.value?.recovery.state === "recovered" && current.value.worker_quiescent && ["interrupted", "dispatch_unconfirmed"].includes(current.value.state) ? "已停止，无需接续" : current.value ? stateNames[current.value.state] || "状态待核对" : "状态待核对");
const dataText = computed(() => current.value?.recovery.state === "recovered" ? outcomeNames[current.value.recovery.outcome || ""] || "数据决定待核对" : recorded.value ? `${outcomeNames[recorded.value.outcome]}（原结案记录）` : current.value ? "数据与访问尚未结案" : "当前数据状态暂不可核对");
const cleanupText = computed(() => current.value?.recovery.cleanup_state === "completed" ? "已完成" : current.value?.recovery.cleanup_state === "pending" ? "清理中，数据库暂不可用" : recorded.value ? recorded.value.cleanup_state === "completed" ? "已完成（原结案记录）" : "未进入管理员维护（原结案记录）" : current.value?.recovery.state === "recovered" && current.value.recovery.outcome === "original_preserved" ? "未进入管理员维护" : current.value ? "尚无清理决定" : "当前清理状态暂不可核对");
let disposed = false, loading = false, epoch = 0, timer: ReturnType<typeof setInterval>;
async function load() {
  if (disposed || loading) return;
  loading = true;
  const generation = epoch, id = props.job.id;
  try {
    const out = await props.api<View>(`/databases/jobs/${id}/restore-recovery`);
    if (disposed || generation !== epoch || props.job.id !== id) return;
    if (out.job_id !== id || !/^[a-f0-9]{64}$/.test(out.operation_SHA256)) throw new Error("原恢复状态不匹配，请重新核对");
    const saved = out.recorded_result;
    if (saved && (saved.basis !== "completed_control" || saved.job_id !== id || saved.operation_SHA256 !== out.operation_SHA256 || !/^[a-f0-9]{32}$/.test(saved.request_id) || saved.request_id !== out.controls.at(-1)?.id || out.controls.some(c => c.state !== "completed") || !Number.isSafeInteger(saved.revision) || saved.revision < 1 || !Number.isFinite(Date.parse(saved.recorded_at)) || !["completed", "not_required"].includes(saved.cleanup_state) || !(saved.result_state === "succeeded" && saved.outcome === "committed" && saved.cleanup_state === "completed" || saved.result_state === "failed" && ["original_restored", "original_preserved"].includes(saved.outcome) && (saved.cleanup_state === "completed" || saved.outcome === "original_preserved")))) throw new Error("原结案记录与当前任务不匹配，请重新核对");
    view.value = out; error.value = "";
  } catch (e) {
    if (!disposed && generation === epoch) error.value = e instanceof Error ? e.message : "原恢复状态暂不可核对";
  } finally { loading = false; if (!disposed && generation !== epoch) void load(); }
}
function authorize(mode: "start" | "resume") {
  const v = view.value;
  if (!v || recorded.value || submitting.value || error.value || v.status_error || !(mode === "start" ? v.can_start : v.can_resume)) return;
  const after = mode === "resume" ? v.current?.latest_worker_id : undefined;
  if (mode === "resume" && (!after || !v.current?.worker_quiescent)) return;
  if (!intent.value || intent.value.operation_SHA256 !== v.operation_SHA256 || intent.value.after_worker !== after) {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    intent.value = { request_id: Array.from(bytes, n => n.toString(16).padStart(2, "0")).join(""), operation_SHA256: v.operation_SHA256, ...(after ? { after_worker: after } : {}) };
  }
  password.value = ""; code.value = ""; submitError.value = ""; proofOpen.value = true;
}
function currentSubmission(id: string, original: Intent) {
  const current = intent.value;
  return !disposed && props.job.id === id && !!current &&
    current.request_id === original.request_id && current.operation_SHA256 === original.operation_SHA256 &&
    current.after_worker === original.after_worker;
}
async function submit() {
  if (!intent.value || submitting.value || !password.value) return;
  const original = { ...intent.value }, id = props.job.id;
  const payload = { ...original, password: password.value, code: code.value };
  password.value = ""; code.value = ""; submitError.value = ""; submitting.value = true;
  try {
    await props.api(`/databases/jobs/${id}/restore-recovery`, "POST", payload, original.request_id);
    // Refreshing this task advances the read epoch while its POST can still be pending.
    // Acknowledgements belong to the original task and intent, independent of that refresh.
    if (!currentSubmission(id, original)) return;
    proofOpen.value = false;
    ElMessage.success("恢复意图已保存，正在核对原任务"); emit("changed");
  } catch (e) {
    if (currentSubmission(id, original)) submitError.value = (e instanceof Error ? e.message : "提交结果待核对") + "。请核对原请求，再次确认会沿用相同编号。";
  } finally {
    payload.password = ""; payload.code = ""; submitting.value = false;
    if (!disposed && props.job.id === id) await load();
  }
}
watch(proofOpen, open => { if (!open) { password.value = ""; code.value = ""; } });
watch(() => [props.job.id, props.job.state, props.job.updated_at], ([id], [old]) => {
  epoch++;
  if (id !== old) { view.value = null; intent.value = null; proofOpen.value = false; password.value = ""; code.value = ""; }
  void load();
});
onMounted(() => { void load(); timer = setInterval(() => void load(), 5000); });
onBeforeUnmount(() => { disposed = true; epoch++; clearInterval(timer); password.value = ""; code.value = ""; });
</script>

<template>
  <section class="database-job-recovery" aria-label="数据库恢复核对">
    <h3>核对与恢复</h3>
    <el-alert v-if="error || view?.status_error" :title="error || view?.status_error" type="warning" :closable="false" />
    <p class="recovery-note">核对原任务的数据与账户访问状态。工作停止后，需要明确确认才能接续。</p>
    <p v-if="recorded" class="recovery-note" role="status">数据与清理结果来自原已结案记录；当前工作进程状态仍待核对。</p>
    <dl v-if="view" class="recovery-status">
      <dt>工作进程</dt><dd>{{ workerText }}</dd>
      <dt>数据决定</dt><dd>{{ dataText }}</dd>
      <dt>管理员清理</dt><dd>{{ cleanupText }}</dd>
      <template v-if="latest"><dt>当前控制</dt><dd>{{ stateNames[latest.state] || latest.state }}</dd><dt>原请求编号</dt><dd><code>{{ latest.id }}</code></dd></template>
    </dl>
    <p v-if="latest?.last_error" class="recovery-warning">{{ latest.last_error }}</p>
    <el-alert v-if="latest?.original_error && latest.original_error !== view?.task_error" :title="'首次失败：'+latest.original_error" type="error" :closable="false" />
    <div class="recovery-actions">
      <el-button v-if="!recorded && view?.can_start" type="primary" :disabled="!!error || !!view.status_error || submitting" @click="authorize('start')">核对并恢复访问</el-button>
      <el-button v-if="!recorded && view?.can_resume" type="primary" :disabled="!!error || !!view.status_error || submitting" @click="authorize('resume')">明确接续原恢复</el-button>
      <el-button :disabled="submitting" @click="load">重新核对状态</el-button>
    </div>
    <details v-if="view?.controls.length" class="recovery-history"><summary>控制历史（{{ view.controls.length }}）</summary>
      <div v-for="c in view.controls" :key="c.id" class="recovery-history-row"><code>{{ c.id }}</code><span>{{ stateNames[c.state] || c.state }}</span><small v-if="c.observation?.worker_id">原工作：{{ c.observation.worker_id }}</small></div>
    </details>
    <el-dialog v-model="proofOpen" title="确认数据库恢复控制" width="min(440px, calc(100vw - 24px))" append-to-body :close-on-click-modal="false" :close-on-press-escape="!submitting" :show-close="!submitting">
      <el-alert v-if="submitError" :title="submitError" type="warning" :closable="false" />
      <p>将核对同一原恢复任务并处理数据与访问状态。请使用当前面板账户再次确认。</p>
      <p class="recovery-intent">请求编号：<code>{{ intent?.request_id }}</code></p>
      <p v-if="intent?.after_worker" class="recovery-intent">接续已停止工作：<code>{{ intent.after_worker }}</code></p>
      <el-form label-position="top" @submit.prevent="submit">
        <el-form-item label="当前面板密码"><el-input v-model="password" aria-label="恢复控制面板密码" type="password" show-password autocomplete="current-password" :disabled="submitting" /></el-form-item>
        <el-form-item label="动态验证码 / 恢复码（已开启二次验证时必填）"><el-input v-model="code" aria-label="恢复控制验证码" autocomplete="one-time-code" :disabled="submitting" /></el-form-item>
        <div class="recovery-actions"><el-button :disabled="submitting" @click="proofOpen = false">取消</el-button><el-button type="primary" native-type="submit" :loading="submitting" :disabled="!password">确认处理原任务</el-button></div>
      </el-form>
    </el-dialog>
  </section>
</template>

<style scoped>
.database-job-recovery { margin: 18px 0; border: 1px solid var(--el-border-color-light); border-radius: 8px; padding: 16px; }
h3 { margin: 0 0 12px; font-size: 15px; }
.recovery-note, .recovery-intent { color: var(--el-text-color-secondary); font-size: 13px; line-height: 1.7; }
.recovery-status { display: grid; grid-template-columns: 86px minmax(0, 1fr); gap: 10px; font-size: 13px; }
dt { color: var(--el-text-color-secondary); } dd { margin: 0; }
code, .recovery-warning, small { overflow-wrap: anywhere; word-break: break-word; }
.recovery-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }
.recovery-actions :deep(.el-button + .el-button) { margin-left: 0; }
.recovery-warning { font-size: 13px; color: var(--el-color-warning-dark-2); }
.recovery-history { font-size: 12px; margin-top: 16px; }
.recovery-history summary { cursor: pointer; color: var(--el-text-color-secondary); }
.recovery-history-row { display: grid; gap: 6px; margin-top: 10px; padding-top: 10px; border-top: 1px solid var(--el-border-color-lighter); }
.recovery-intent { font-size: 12px; }
@media(max-width:480px) { .database-job-recovery { padding: 12px; } .recovery-status { grid-template-columns: 72px minmax(0,1fr); gap: 8px; } }
</style>
