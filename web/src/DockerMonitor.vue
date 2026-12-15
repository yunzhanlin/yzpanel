<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";
type Container = { Id: string; Names: string[]; State: string };
type Sample = {
  id: string;
  observed_at: string;
  cpu_percent: number | null;
  memory_bytes: number | null;
  memory_limit_bytes: number | null;
  network_rx_bytes: number | null;
  network_tx_bytes: number | null;
  pids: number | null;
};
const props = defineProps<{
  items: Container[];
  api: <T>(path: string) => Promise<T>;
}>();
defineEmits<{ inspect: [id: string]; logs: [id: string] }>();
const page = ref(1),
  automatic = ref(false),
  pending = ref(false);
const running = computed(() =>
  props.items.filter(
    (c) => c.State === "running" && /^[a-f0-9]{64}$/.test(c.Id),
  ),
);
const rows = computed(() =>
  running.value.slice((page.value - 1) * 8, page.value * 8),
);
const samples = ref<Record<string, Sample | null>>({});
const previous = ref<Record<string, Sample | null>>({});
function throughput(id: string, field: "network_rx_bytes" | "network_tx_bytes") {
  const before = previous.value[id], after = samples.value[id];
  if (!before || !after) return "—";
  const ms = Date.parse(after.observed_at) - Date.parse(before.observed_at);
  const a = before[field], b = after[field];
  if (ms <= 0 || a == null || b == null || b < a || !Number.isSafeInteger(a) || !Number.isSafeInteger(b)) return "—";
  const speed = (b - a) * 1000 / ms;
  return (speed < 1024 ? speed.toFixed(1) + " B" : bytes(speed)) + "/s";
}
function memoryUsage(s?: Sample | null) {
  if (s?.memory_bytes == null || !s.memory_limit_bytes) return "—";
  return (100 * s.memory_bytes / s.memory_limit_bytes).toFixed(1) + "%";
}
let epoch = 0,
  timer: ReturnType<typeof setTimeout> | undefined;
function bytes(n: number | null) {
  if (n === null) return "—";
  return n >= 1073741824
    ? (n / 1073741824).toFixed(2) + " GiB"
    : n >= 1048576
      ? (n / 1048576).toFixed(1) + " MiB"
      : (n / 1024).toFixed(1) + " KiB";
}
async function refresh() {
  clearTimeout(timer);
  const token = ++epoch,
    queue = rows.value.slice();
  pending.value = true;
  async function worker() {
    while (token === epoch && queue.length) {
      const id = queue.shift()!.Id;
      try {
        const s = await props.api<Sample>(
          "/docker/containers/" + id + "/stats",
        );
        if (
          s.id !== id ||
          !Number.isFinite(Date.parse(s.observed_at)) ||
          ![
            s.cpu_percent,
            s.memory_bytes,
            s.memory_limit_bytes,
            s.network_rx_bytes,
            s.network_tx_bytes,
            s.pids,
          ].every((v) => v === null || (Number.isFinite(v) && v >= 0))
        )
          throw Error();
        if (token === epoch) {
          previous.value[id] = samples.value[id] ?? null;
          samples.value[id] = s;
        }
      } catch {
        if (token === epoch) samples.value[id] = null;
      }
    }
  }
  await Promise.all([worker(), worker()]);
  if (token !== epoch) return;
  pending.value = false;
  if (automatic.value && rows.value.length)
    timer = setTimeout(() => {
      if (!document.hidden) void refresh();
      else automatic.value = false;
    }, 10000);
}
watch(running, () => {
  page.value = 1;
});
watch(
  rows,
  () => {
    previous.value = {};
    samples.value = {};
    void refresh();
  },
  { immediate: true },
);
watch(automatic, (enabled) => {
  clearTimeout(timer);
  if (enabled && !pending.value) void refresh();
});
onBeforeUnmount(() => {
  epoch++;
  clearTimeout(timer);
});
</script>
<template>
  <div class="monitor-tools">
    <span>运行中 {{ running.length }} 个 · 网络收发为累计值</span>
    <el-checkbox v-model="automatic" :disabled="!running.length"
      >每 10 秒采样</el-checkbox
    >
    <el-button :loading="pending" :disabled="!running.length" @click="refresh"
      >刷新指标</el-button
    >
  </div>
  <el-table :data="rows" empty-text="没有匹配的运行中容器">
    <el-table-column label="容器 / 采样时间" min-width="172"
      ><template #default="{ row }">
        <strong>{{
          row.Names?.[0]?.replace(/^\//, "") || row.Id.slice(0, 12)
        }}</strong>
        <small>{{
          samples[row.Id]
            ? formatPanelDateTime(samples[row.Id]!.observed_at)
            : samples[row.Id] === null
              ? "采样失败"
              : "采样中"
        }}</small>
      </template></el-table-column
    >
    <el-table-column label="CPU" width="104"
      ><template #default="{ row }">{{
        samples[row.Id]?.cpu_percent == null
          ? "—"
          : samples[row.Id]!.cpu_percent!.toFixed(2) + "%"
      }}</template></el-table-column
    >
    <el-table-column label="内存 / 上限" min-width="176"
      ><template #default="{ row }"
        >{{ bytes(samples[row.Id]?.memory_bytes ?? null) }} /
        {{ bytes(samples[row.Id]?.memory_limit_bytes ?? null) }}
        <small>使用率 {{ memoryUsage(samples[row.Id]) }}</small></template
      ></el-table-column
    >
    <el-table-column label="接收 / 发送" min-width="180"
      ><template #default="{ row }"
        >{{ bytes(samples[row.Id]?.network_rx_bytes ?? null) }} /
        {{ bytes(samples[row.Id]?.network_tx_bytes ?? null) }}
        <small>{{ throughput(row.Id, "network_rx_bytes") }} / {{ throughput(row.Id, "network_tx_bytes") }}</small></template
      ></el-table-column
    >
    <el-table-column label="进程" width="70"
      ><template #default="{ row }">{{
        samples[row.Id]?.pids ?? "—"
      }}</template></el-table-column
    >
    <el-table-column label="操作" width="112" fixed="right"
      ><template #default="{ row }"
        ><el-button link type="primary" @click="$emit('inspect', row.Id)"
          >诊断</el-button
        ><el-button link type="primary" @click="$emit('logs', row.Id)"
          >日志</el-button
        ></template
      ></el-table-column
    >
  </el-table>
  <el-pagination
    v-if="running.length > 8"
    v-model:current-page="page"
    :total="running.length"
    :page-size="8"
    layout="prev,pager,next"
  />
</template>
<style scoped>
.monitor-tools {
  display: flex;
  gap: 12px;
  flex-wrap: wrap;
  align-items: center;
  padding: 8px 12px;
  color: var(--el-text-color-secondary);
}
small {
  font-variant-numeric: tabular-nums;
  display: block;
  color: var(--el-text-color-secondary);
}
</style>
