<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";

interface Process {
  pid: number;
  name: string;
  cpu_percent: number;
  cpu_available: boolean;
  memory: number;
  state: string;
}

const props = defineProps<{ api: <T>(path: string) => Promise<T> }>();
const processes = ref<Process[]>([]);
const sort = ref<"cpu" | "memory">("cpu");
const query = ref("");
const loading = ref(false);
const error = ref("");
const sampledAt = ref("");
let generation = 0;
let disposed = false;

const states: Record<string, string> = {
  R: "运行中", S: "休眠", I: "空闲", D: "等待 I/O", Z: "僵尸", T: "已停止", t: "跟踪中",
};
const rows = computed(() => {
  const term = query.value.trim().toLowerCase();
  return term ? processes.value.filter(row => String(row.pid).includes(term) ||
    row.name.toLowerCase().includes(term)) : processes.value;
});

async function refresh() {
  if (disposed) return;
  const ticket = ++generation;
  loading.value = true;
  error.value = "";
  processes.value = [];
  sampledAt.value = "";
  try {
    const result = await props.api<{ processes: Process[]; cpu?: { sampled_at?: string } }>(
      `/monitor/processes?sort=${sort.value}`);
    if (ticket !== generation) return;
    if (!Array.isArray(result?.processes) || result.processes.length > 500 ||
        new Set(result.processes.map(row => row?.pid)).size !== result.processes.length ||
        result.processes.some(row => !row || !Number.isSafeInteger(row.pid) || row.pid <= 0 ||
          typeof row.name !== "string" || !Number.isSafeInteger(row.memory) || row.memory < 0 ||
          !Number.isFinite(row.cpu_percent) || row.cpu_percent < 0 || typeof row.cpu_available !== "boolean" ||
          typeof row.state !== "string")) {
      throw new Error("进程采样结果无法核对");
    }
    processes.value = result.processes;
    const timestamp = result.cpu?.sampled_at;
    if (timestamp && Number.isFinite(Date.parse(timestamp))) sampledAt.value = timestamp;
  } catch (cause) {
    if (ticket === generation) error.value = cause instanceof Error ? cause.message : "当前进程状态暂不可用";
  } finally {
    if (ticket === generation) loading.value = false;
  }
}

onMounted(refresh);
watch(sort, refresh);
onUnmounted(() => { disposed = true; generation++; });
</script>

<template>
  <section class="hardening-processes" aria-label="当前进程" :aria-busy="loading">
    <div class="process-controls">
      <el-input v-model="query" aria-label="搜索进程" placeholder="搜索 PID 或名称" clearable />
      <el-select v-model="sort" aria-label="进程排序">
        <el-option label="按 CPU 排序" value="cpu" />
        <el-option label="按内存排序" value="memory" />
      </el-select>
      <el-button :loading="loading" @click="refresh">刷新进程</el-button>
    </div>
    <p v-if="sampledAt">采样时间 {{ formatPanelDateTime(sampledAt) }} · 显示 {{ processes.length }} 条</p>
    <el-alert v-if="error" role="alert" type="error" :title="error" :closable="false" />
    <el-table :data="rows" row-key="pid" max-height="410" :empty-text="loading ? '正在采样' : '当前没有匹配进程'">
      <el-table-column prop="pid" label="PID" width="90" />
      <el-table-column prop="name" label="进程" min-width="135" />
      <el-table-column label="状态" min-width="105">
        <template #default="{ row }">{{ states[row.state] ?? row.state }}</template>
      </el-table-column>
      <el-table-column label="CPU" align="right" width="90">
        <template #default="{ row }">{{ row.cpu_available ? row.cpu_percent.toFixed(1) + '%' : '未知' }}</template>
      </el-table-column>
      <el-table-column label="常驻内存" align="right" width="120">
        <template #default="{ row }">{{ (row.memory / 1048576).toFixed(1) }} MiB</template>
      </el-table-column>
    </el-table>
  </section>
</template>

<style scoped>
.hardening-processes { width: 100%; min-width: 0; }
.process-controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 10px; }
.process-controls .el-input { max-width: min(100%, 240px); }
.process-controls .el-select { width: 150px; }
.process-controls .el-button { margin-left: 0; }
</style>
