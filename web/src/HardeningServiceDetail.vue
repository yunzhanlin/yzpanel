<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";

interface Detail {
  name: string;
  description: string;
  load_state: string;
  active_state: string;
  sub_state: string;
  startup_state: string;
  main_pid: number;
  invocation_id: string;
  fragment_path: string;
  drop_in_paths: string;
  service_user: string;
  result: string;
  checked_at: string;
  journal_state: "ready" | "unavailable";
  journal: string;
  journal_truncated: boolean;
}
const props = defineProps<{
  unit: string;
  serviceUrl: string;
  api: <T>(path: string, method?: string, body?: unknown, key?: string, signal?: AbortSignal) => Promise<T>;
}>();
const emit = defineEmits<{ close: [] }>();
const detail = ref<Detail>();
const loading = ref(false);
const error = ref("");
let pending: AbortController | undefined;

async function refresh() {
  pending?.abort();
  const request = new AbortController(), unit = props.unit;
  pending = request;
  detail.value = undefined;
  error.value = "";
  loading.value = true;
  try {
    const out = await props.api<Detail>(`${props.serviceUrl}${encodeURIComponent(unit)}`,
      "GET", undefined, undefined, request.signal);
    if (pending !== request) return;
    if (out.name !== unit || !Number.isFinite(Date.parse(out.checked_at)) ||
        !Number.isSafeInteger(out.main_pid) || out.main_pid < 0 ||
        [out.active_state, out.load_state, out.sub_state, out.startup_state, out.description, out.fragment_path,
          out.drop_in_paths, out.service_user, out.result, out.journal].some(value => typeof value !== "string") ||
        !["ready", "unavailable"].includes(out.journal_state) || typeof out.journal_truncated !== "boolean" ||
        out.journal_state === "unavailable" && (out.journal !== "" || out.journal_truncated)) {
      throw new Error("系统服务详情与所选服务不符");
    }
    detail.value = out;
  } catch (cause) {
    if (pending === request && !request.signal.aborted) {
      error.value = cause instanceof Error ? cause.message : "读取系统服务详情失败";
    }
  } finally {
    if (pending === request) {
      pending = undefined;
      loading.value = false;
    }
  }
}
watch([() => props.unit, () => props.serviceUrl], refresh, { immediate: true });
onBeforeUnmount(() => { pending?.abort(); pending = undefined; });
</script>

<template>
  <el-dialog :model-value="true" :title="unit + ' · 系统服务'" width="min(790px, 94vw)" append-to-body
    @update:model-value="(visible: boolean) => { if (!visible) emit('close'); }">
    <p v-if="loading" role="status">正在读取服务和日志…</p>
    <el-alert v-if="error" type="error" :title="error" :closable="false" />
    <template v-if="detail">
      <p v-if="detail.description">{{ detail.description }}</p>
      <dl class="hardening-service-values">
        <dt>加载 / 运行状态</dt><dd>{{ detail.load_state }} / {{ detail.active_state }} · {{ detail.sub_state }}</dd>
        <dt>开机启动状态</dt><dd>{{ detail.startup_state || '未设置' }}</dd>
        <dt>主进程</dt><dd>{{ detail.main_pid || '无主进程' }}</dd>
        <dt>服务账户</dt><dd>{{ detail.service_user || 'systemd 默认' }}</dd>
        <dt>最近运行结果</dt><dd>{{ detail.result || '未记录' }}</dd>
        <dt>服务配置文件</dt><dd>{{ detail.fragment_path || '未设置' }}</dd>
        <template v-if="detail.drop_in_paths"><dt>配置覆盖文件</dt><dd>{{ detail.drop_in_paths }}</dd></template>
        <dt>检查时间</dt><dd>{{ formatPanelDateTime(detail.checked_at) }}</dd>
      </dl>
      <h4>服务日志</h4>
      <el-alert v-if="detail.journal_state === 'unavailable'" type="warning" title="当前无法读取此服务的 systemd 日志" :closable="false" />
      <template v-else-if="detail.journal">
        <p>最近 80 条以内，最新记录在前。{{ detail.journal_truncated ? '已达到读取上限。' : '' }}</p>
        <pre tabindex="0" aria-label="服务日志">{{ detail.journal }}</pre>
      </template>
      <p v-else>当前没有服务日志。</p>
    </template>
    <template #footer>
      <el-button @click="emit('close')">关闭</el-button>
      <el-button type="primary" :loading="loading" @click="refresh">刷新详情</el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.hardening-service-values { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 8px 16px; }
.hardening-service-values dt { color: var(--el-text-color-secondary); }
.hardening-service-values dd { margin: 0; overflow-wrap: anywhere; }
pre { max-height: 320px; overflow: auto; padding: 10px 12px; background: var(--el-fill-color-light); border: 1px solid var(--el-border-color-light); border-radius: 6px; }
@media (max-width: 480px) {
  .hardening-service-values { grid-template-columns: minmax(0, 1fr); gap: 4px; }
  .hardening-service-values dd + dt { margin-top: 6px; }
}
</style>
