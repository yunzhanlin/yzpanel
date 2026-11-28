<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import { ElMessageBox } from "element-plus";

type API = <T>(path: string, method?: string, body?: unknown, key?: string) => Promise<T>;
interface Pending {
  id: string;
  sha256: string;
  recovery_permitted: boolean;
  detail: string;
}
interface Intent { id: string; sha256: string; key: string; job?: string }
interface History {
  id: string;
  sha256: string;
  state: string;
  finished_at: string;
  detail: string;
  recovery_job_id?: string;
}
interface RequestStatus {
  found: boolean;
  transaction_id: string;
  plan_sha256: string;
  job_id?: string;
  state?: string;
}
const props = defineProps<{ api: API; onJob: (id: string) => Promise<void> }>();
const emit = defineEmits<{ refreshed: [] }>();
const idPattern = /^[a-f0-9]{32}$/;
const shaPattern = /^[a-f0-9]{64}$/;
const storageKey = `panel-intrusion-recovery:${location.pathname}`;
const pending = ref<Pending | null>(null);
const history = ref<History[]>([]), historyPage = ref(1), workspaceDetail = ref("");
const intent = ref<Intent>();
const loading = ref(false), busy = ref(false), error = ref(""), trackingError = ref("");
const lookupMissing = ref(false);
let disposed = false;

function remember(value: Intent | undefined) {
  if (value) sessionStorage.setItem(storageKey, JSON.stringify(value));
  else sessionStorage.removeItem(storageKey);
  if (!disposed) intent.value = value;
}

async function findRequest() {
  const original = intent.value;
  if (!original || original.job || busy.value || loading.value || disposed) return;
  lookupMissing.value = false;
  busy.value = true;
  error.value = "";
  try {
    const query = new URLSearchParams({ transaction_id: original.id, plan_sha256: original.sha256 });
    const status = await props.api<RequestStatus>(`/software/intrusion-prevention/recover/requests/${original.key}?${query}`);
    if (disposed) return;
    if (status?.transaction_id !== original.id || status.plan_sha256 !== original.sha256) {
      throw new Error("原恢复请求身份无法核对");
    }
    if (status.found === false && status.job_id === undefined && status.state === undefined) {
      lookupMissing.value = true;
      return;
    }
    if (status.found !== true || typeof status.job_id !== "string" || !idPattern.test(status.job_id) ||
        status.job_id === original.id || typeof status.state !== "string" || !status.state) {
      throw new Error("原恢复任务回执无法核对");
    }
    remember({ ...original, job: status.job_id });
  } catch (e) {
    if (!disposed) error.value = (e as Error).message;
  } finally {
    if (!disposed) busy.value = false;
  }
}

async function refresh() {
  if (loading.value || busy.value || disposed) return;
  loading.value = true;
  error.value = "";
  pending.value = null;
  history.value = [];
  workspaceDetail.value = "";
  try {
    const view = await props.api<{ format: number; state_known: boolean; pending: Pending | null; history?: History[]; detail?: string }>("/software/intrusion-prevention/workspace");
    if (disposed) return;
    const row = view?.pending;
    if (view?.format !== 1 || typeof view.state_known !== "boolean" ||
        row !== null && (view.state_known || typeof row?.id !== "string" || !idPattern.test(row.id) ||
          typeof row.sha256 !== "string" || !shaPattern.test(row.sha256) ||
          typeof row.recovery_permitted !== "boolean" || typeof row.detail !== "string")) {
      throw new Error("无法核对防入侵原事务");
    }
    const rows = view.history === undefined ? [] : view.history;
    if (!Array.isArray(rows) || rows.length > 512 || rows.some(item => !item ||
        typeof item.id !== "string" || !idPattern.test(item.id) || typeof item.sha256 !== "string" || !shaPattern.test(item.sha256) ||
        typeof item.state !== "string" || !item.state || typeof item.finished_at !== "string" || typeof item.detail !== "string" ||
        item.recovery_job_id !== undefined && (typeof item.recovery_job_id !== "string" || !idPattern.test(item.recovery_job_id) || item.recovery_job_id === item.id)) ||
        new Set(rows.map(item => item.id)).size !== rows.length || view.detail !== undefined && typeof view.detail !== "string") {
      throw new Error("无法核对防入侵恢复历史");
    }
    pending.value = row;
    history.value = rows;
    historyPage.value = 1;
    workspaceDetail.value = view.detail ?? "";
  } catch (e) {
    if (!disposed) error.value = (e as Error).message;
  } finally {
    if (!disposed) { loading.value = false; emit("refreshed"); }
  }
}

function historyState(state: string) {
  return ({ target_backend_recovered: "目标后端恢复已闭合", previous_backend_recovered: "旧后端恢复已闭合",
    committed: "事务已提交", rolled_back: "事务已回滚", not_started: "操作未开始" } as Record<string, string>)[state] ?? "待核对";
}

async function inspectHistoryJob(row: History) {
  if (!row.recovery_job_id || busy.value || loading.value || disposed) return;
  busy.value = true;
  error.value = "";
  try { await props.onJob(row.recovery_job_id); }
  catch (e) { if (!disposed) error.value = (e as Error).message; }
  finally { if (!disposed) busy.value = false; }
}

async function inspectJob() {
  const original = intent.value;
  if (!original?.job || busy.value || loading.value || disposed) return;
  busy.value = true;
  error.value = "";
  try {
    const job = await props.api<{ id: string; target_id: string; kind: string; state: string }>(`/jobs/${original.job}`);
    if (disposed) return;
    if (job?.id !== original.job || job.target_id !== "intrusion-prevention" || job.kind !== "software_recover") {
      throw new Error("原恢复任务身份无法核对");
    }
    if (["succeeded", "failed", "canceled", "cancelled"].includes(job.state)) {
      remember(undefined);
      pending.value = null;
    }
    await props.onJob(original.job);
  } catch (e) {
    if (!disposed) error.value = (e as Error).message;
  } finally {
    if (!disposed) {
      busy.value = false;
      if (!pending.value) void refresh();
    }
  }
}

async function submit() {
  const row = pending.value;
  const prior = intent.value;
  if (!row?.recovery_permitted || busy.value || loading.value || trackingError.value || prior?.job ||
      prior && (!lookupMissing.value || prior.id !== row.id || prior.sha256 !== row.sha256)) return;
  busy.value = true;
  error.value = "";
  try {
    await ElMessageBox.confirm(
      `按原任务 ${row.id} 和 SHA-256 ${row.sha256} 恢复。执行器将重新核对当前保护状态。`,
      "确认恢复 SSH 防入侵",
      { type: "warning", confirmButtonText: prior ? "继续提交原请求" : "按原事务恢复", cancelButtonText: "取消" },
    );
    if (disposed || pending.value !== row) return;
    const original = prior ?? {
      id: row.id, sha256: row.sha256,
      key: Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2, "0")).join(""),
    };
    remember(original);
    lookupMissing.value = false;
    const result = await props.api<{ job_id: string }>("/software/intrusion-prevention/recover", "POST",
      { settings: { transaction_id: row.id, plan_sha256: row.sha256, confirm: row.id } }, original.key);
    if (typeof result?.job_id !== "string" || !idPattern.test(result.job_id) || result.job_id === original.id) {
      throw new Error("恢复任务回执无法核对");
    }
    if (!disposed) {
      remember({ ...original, job: result.job_id });
      await props.onJob(result.job_id);
    }
  } catch (e) {
    if (!disposed && e !== "cancel" && e !== "close") error.value = (e as Error).message || "恢复请求结果待核对";
  } finally {
    if (!disposed) busy.value = false;
  }
}

onMounted(() => {
  try {
    const raw = sessionStorage.getItem(storageKey);
    if (raw !== null) {
      const value = JSON.parse(raw);
      if (![value?.id, value?.key].every(v => typeof v === "string" && idPattern.test(v)) ||
          typeof value.sha256 !== "string" || !shaPattern.test(value.sha256) ||
          value.job !== undefined && (typeof value.job !== "string" || !idPattern.test(value.job))) throw new Error();
      intent.value = value;
    }
  } catch {
    trackingError.value = "本地恢复记录无法读取，请在任务列表核对原恢复请求。";
  }
  void refresh();
});
onUnmounted(() => { disposed = true; });
</script>

<template>
  <section class="intrusion-recovery" aria-label="防入侵原事务恢复" :aria-busy="loading || busy">
    <div class="intrusion-recovery-heading">
      <strong>原事务恢复</strong>
      <el-button size="small" :loading="loading" :disabled="busy" @click="refresh">核对原事务</el-button>
    </div>
    <el-alert v-if="trackingError || error" type="warning" :title="trackingError || error" :closable="false" />
    <template v-if="pending">
      <dl><dt>原任务</dt><dd>{{ pending.id }}</dd><dt>SHA-256</dt><dd>{{ pending.sha256 }}</dd></dl>
      <p>{{ pending.detail }}</p>
      <el-button v-if="!intent" type="warning" plain
        :disabled="busy || loading || !!trackingError || !pending.recovery_permitted"
        @click="submit">按原事务恢复</el-button>
      <el-button v-if="intent && !intent.job && lookupMissing && intent.id === pending.id && intent.sha256 === pending.sha256 && pending.recovery_permitted"
        :disabled="busy || loading || !!trackingError" type="warning" plain @click="submit">继续提交原请求</el-button>
    </template>
    <template v-if="intent && !intent.job">
      <p>{{ lookupMissing ? "暂未查到原恢复请求。" : "恢复请求结果待核对。" }}原任务 {{ intent.id }}</p>
      <el-button size="small" :disabled="busy || loading" @click="findRequest">查找原恢复任务</el-button>
    </template>
    <el-button v-if="intent?.job" size="small" :disabled="busy || loading" @click="inspectJob">查看原恢复任务</el-button>
    <p v-if="!pending && !error && workspaceDetail" class="intrusion-workspace-detail">{{ workspaceDetail }}</p>
    <section v-if="history.length" class="intrusion-history" aria-label="防入侵恢复历史">
      <h4>恢复历史</h4>
      <p>历史回执用于核对已结束的事务，当前防护状态须另行检查。</p>
      <div class="intrusion-history-scroll">
        <table>
          <thead><tr><th>完成时间</th><th>原任务</th><th>结果与说明</th><th>操作</th></tr></thead>
          <tbody><tr v-for="row in history.slice((historyPage - 1) * 10, historyPage * 10)" :key="row.id">
            <td>{{ row.finished_at }}</td>
            <td :title="row.id"><code>{{ row.id.slice(0, 8) }}</code></td>
            <td><strong>{{ historyState(row.state) }}</strong><p>{{ row.detail }}</p></td>
            <td><el-button v-if="row.recovery_job_id" size="small" :disabled="busy || loading" @click="inspectHistoryJob(row)">查看恢复任务</el-button><span v-else>—</span></td>
          </tr></tbody>
        </table>
      </div>
      <el-pagination v-if="history.length > 10" v-model:current-page="historyPage" :page-size="10" :total="history.length" layout="prev, pager, next" :disabled="busy || loading" />
    </section>
  </section>
</template>

<style scoped>
.intrusion-recovery { margin-top: 16px; border-top: 1px solid var(--panel-border, #e8edf3); padding-top: 12px; min-width: 0; }
.intrusion-recovery-heading { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
dl { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 4px 12px; }
dd { margin: 0; font-family: monospace; }
dd, p { overflow-wrap: anywhere; }
.intrusion-history { margin-top: 16px; }
.intrusion-history h4 { margin: 0 0 8px; }
.intrusion-history-scroll { overflow-x: auto; max-width: 100%; }
.intrusion-history table { width: 100%; min-width: 520px; border-collapse: collapse; text-align: left; }
.intrusion-history th, .intrusion-history td { padding: 8px; border-bottom: 1px solid var(--panel-border, #e8edf3); vertical-align: top; }
.intrusion-history th { color: var(--panel-muted, #64748b); font-weight: 500; }
.intrusion-history td p { margin: 4px 0 0; }
.intrusion-history .el-pagination { margin-top: 12px; }
</style>
