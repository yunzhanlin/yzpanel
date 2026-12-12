<script setup lang="ts">
import { ref, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";
import { formatTrafficBytes } from "./siteTrafficChart";

interface BinaryLogs {
  server_id: string;
  release_id: string;
  observed_at: string;
  enabled: boolean;
  expiry_seconds: number;
  automatic_expiry: boolean;
  total_logs: number;
  total_bytes: number;
  files: { name: string; bytes: number; encrypted: boolean }[];
}

const props = defineProps<{
  api: <T>(path: string) => Promise<T>;
  instance: string;
  release: string;
  active: boolean;
}>();
const emit = defineEmits<{ retention: [] }>();
const report = ref<BinaryLogs>();
const loading = ref(false), error = ref("");
let request = 0;

async function refresh() {
  const current = ++request, { instance, release, active } = props;
  report.value = undefined;
  error.value = "";
  loading.value = false;
  if (!active) return;
  loading.value = true;
  try {
    const result = await props.api<BinaryLogs>(`/databases/instances/${instance}/binary-logs`);
    if (current !== request) return;
    if (result.server_id !== instance || result.release_id !== release) {
      throw new Error("日志清单与当前实例不一致");
    }
    report.value = result;
  } catch (cause) {
    if (current === request) error.value = cause instanceof Error ? cause.message : "读取二进制日志失败";
  } finally {
    if (current === request) loading.value = false;
  }
}

watch(() => [props.instance, props.release, props.active], refresh, { immediate: true });

</script>

<template>
  <section v-loading="loading" aria-label="MySQL 二进制日志" class="binary-logs">
    <div class="binary-logs-header">
      <span v-if="report">采样时间 {{ formatPanelDateTime(report.observed_at) }}</span>
      <el-button v-if="report?.enabled" @click="emit('retention')">调整保留期限</el-button>
      <el-button :loading="loading" @click="refresh">刷新清单</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <template v-if="report">
      <el-empty v-if="!report.enabled" description="该实例未启用二进制日志" :image-size="64" />
      <template v-else>
        <dl class="binary-logs-summary">
          <dt>日志文件</dt><dd>{{ report.total_logs.toLocaleString("zh-CN") }} 个</dd>
          <dt>占用空间</dt><dd>{{ formatTrafficBytes(report.total_bytes) }}</dd>
          <dt>自动过期</dt>
          <dd>{{ report.automatic_expiry && report.expiry_seconds > 0 ? `${report.expiry_seconds.toLocaleString("zh-CN")} 秒` : "已关闭" }}</dd>
        </dl>
        <el-table :data="report.files" row-key="name">
          <el-table-column prop="name" label="文件" min-width="175" />
          <el-table-column label="大小" min-width="90">
            <template #default="{ row }">{{ formatTrafficBytes(row.bytes) }}</template>
          </el-table-column>
          <el-table-column label="加密" min-width="76">
            <template #default="{ row }">{{ row.encrypted ? "已加密" : "未加密" }}</template>
          </el-table-column>
        </el-table>
        <p v-if="report.total_logs > report.files.length" class="binary-logs-note">
          显示最近 {{ report.files.length }} 个文件。
        </p>
      </template>
    </template>
  </section>
</template>

<style scoped>
.binary-logs { min-height: 140px; }
.binary-logs-header { display: flex; flex-wrap: wrap; gap: 8px 16px; align-items: center; justify-content: flex-end; color: var(--el-text-color-secondary); }
.binary-logs-header span { margin-right: auto; }
.binary-logs-summary { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 6px 14px; margin: 16px 0; }
.binary-logs-summary dt, .binary-logs-note { color: var(--el-text-color-secondary); }
.binary-logs-summary dd { margin: 0; }
</style>
