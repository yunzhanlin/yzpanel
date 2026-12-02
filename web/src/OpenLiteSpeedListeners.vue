<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { formatPanelDateTime } from "./panelTime";

type Listener = { port: number; http_status: number; elapsed_ms: number };
type ListenerReport = { project_id: string; observed_at: string; website: Listener; webadmin: Listener };

const props = defineProps<{
  api: <T>(path: string) => Promise<T>;
  project: { id: string; name: string };
}>();
const emit = defineEmits<{ close: [] }>();
const loading = ref(false);
const report = ref<ListenerReport>();
const error = ref("");
let sequence = 0;

const listeners = computed(() => report.value ? [
  { name: "网站", protocol: "HTTP", ...report.value.website },
  { name: "WebAdmin", protocol: "HTTPS", ...report.value.webadmin },
] : []);

function validListener(value: Listener) {
  return value && Number.isInteger(value.port) && value.port >= 1024 && value.port <= 65535 &&
    Number.isInteger(value.elapsed_ms) && value.elapsed_ms >= 0 &&
    Number.isInteger(value.http_status) && (value.http_status === 0 || value.http_status >= 200 && value.http_status <= 599);
}

function listenerState(status: number) {
  if (status === 0) return { label: "无响应", type: "danger" as const };
  if (status >= 500) return { label: "服务异常", type: "danger" as const };
  if (status >= 400) return { label: "请求受限或页面不可用", type: "warning" as const };
  return { label: "有响应", type: "success" as const };
}

async function refresh() {
  if (loading.value) return;
  const ticket = ++sequence;
  loading.value = true;
  error.value = "";
  report.value = undefined;
  try {
    const next = await props.api<ListenerReport>(`/docker/projects/${props.project.id}/openlitespeed-listeners`);
    if (ticket !== sequence) return;
    if (next.project_id !== props.project.id || !Number.isFinite(Date.parse(next.observed_at)) ||
      !validListener(next.website) || !validListener(next.webadmin) || next.webadmin.port !== next.website.port + 1) {
      throw new Error("OpenLiteSpeed 监听检查结果无法核对");
    }
    report.value = next;
  } catch (cause) {
    if (sequence === ticket) error.value = cause instanceof Error ? cause.message : "OpenLiteSpeed 监听检查失败";
  } finally {
    if (sequence === ticket) loading.value = false;
  }
}

onMounted(refresh);
onBeforeUnmount(() => { sequence++; });
</script>

<template>
  <el-dialog :model-value="true" :title="project.name + ' · OpenLiteSpeed 监听检查'" width="min(760px, 94vw)"
    append-to-body @update:model-value="(value: boolean) => { if (!value) emit('close'); }">
    <el-alert v-if="error" role="alert" type="error" :closable="false" :title="error" />
    <p v-if="loading" role="status">正在检查网站和 WebAdmin…</p>
    <template v-if="report">
      <p role="status">检查时间 {{ formatPanelDateTime(report.observed_at) }}</p>
      <div class="listeners-overflow">
        <table aria-label="OpenLiteSpeed 监听检查">
          <thead><tr><th scope="col">服务</th><th scope="col">服务器回环地址</th><th scope="col">检查结果</th><th scope="col">耗时</th></tr></thead>
          <tbody><tr v-for="row in listeners" :key="row.name">
            <th scope="row">{{ row.name }} <small>{{ row.protocol }}</small></th>
            <td><code>127.0.0.1:{{ row.port }}</code></td>
            <td>
              <el-tag size="small" :type="listenerState(row.http_status).type">{{ listenerState(row.http_status).label }}</el-tag>
              <small v-if="row.http_status">HTTP {{ row.http_status }}</small>
            </td>
            <td>{{ row.elapsed_ms }} ms</td>
          </tr></tbody>
        </table>
      </div>
    </template>
    <template #footer>
      <el-button @click="emit('close')">关闭</el-button>
      <el-button type="primary" :loading="loading" @click="refresh">重新检查</el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.listeners-overflow { overflow-x: auto; margin: 12px 0; }
.listeners-overflow table { border-collapse: collapse; width: 100%; min-width: 500px; text-align: left; }
.listeners-overflow th, .listeners-overflow td { padding: 8px 10px; border-bottom: 1px solid var(--el-border-color-lighter); }
.listeners-overflow small { display: block; font-weight: normal; color: var(--el-text-color-secondary); }
.listeners-overflow td { font-variant-numeric: tabular-nums; }
</style>
