<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from "vue";
import MonitorHistoryChart from "./MonitorHistoryChart.vue";
import { resourcePercent } from "./resourceMetrics";
import type { MonitorHistoryPoint } from "./monitorHistory";
const props = defineProps<{
  samples: { time: number; memory: number | null; cpu: number | null }[];
  historyAllowed: boolean;
  api: <T>(path: string) => Promise<T>;
}>();
const points = ref<MonitorHistoryPoint[]>([]);
const hasHistory = computed(() => props.historyAllowed && points.value.some(
  p => p.samples > p.failures && (p.cpu_percent !== null || p.memory_percent !== null),
));
const list = computed(() =>
  hasHistory.value
    ? points.value
    : props.samples.map((s) => ({
        sampled_at: s.time / 1000,
        cpu_percent: s.cpu,
        memory_percent: s.memory,
        samples: 1,
        failures: 0,
        disk_percent: null,
        disk_read_rate: null,
        disk_write_rate: null,
        network_rx_rate: null,
        network_tx_rate: null,
        load_1: null,
      })),
);
defineExpose({ list });
let timer: ReturnType<typeof setInterval>;
async function update() {
  if (!props.historyAllowed || document.hidden) return;
  try {
    const response = await props.api<{ points: MonitorHistoryPoint[] }>("/monitor/history?range=1h");
    points.value = Array.isArray(response?.points) ? response.points
      .filter(p => Number.isFinite(p?.sampled_at) && p.sampled_at > 0)
      .map(p => {
        const valid = Number.isInteger(p.samples) && Number.isInteger(p.failures)
          && p.failures >= 0 && p.samples > p.failures;
        return {
          ...p,
          cpu_percent: valid ? resourcePercent(p.cpu_percent) : null,
          memory_percent: valid ? resourcePercent(p.memory_percent) : null,
        };
      }) : [];
  } catch {
    points.value = [];
  }
}
onMounted(() => {
  void update();
  timer = setInterval(update, 30000);
});
onUnmounted(() => clearInterval(timer));
</script>
<template>
  <MonitorHistoryChart
    class="qy-trend"
    :title="
      hasHistory
        ? '资源趋势 · 过去 1 小时'
        : '资源趋势 · 会话采样'
    "
    :points="list"
    range="1h"
    :scale="100"
    unit="%"
    percent
    :series="[
      { key: 'cpu_percent', label: 'CPU 使用率', color: '#00ac55' },
      { key: 'memory_percent', label: '内存使用率', color: '#237dff' },
    ]"
    :empty-text="samples.length ? '暂无有效采样' : '等待采样'"
  />
</template>
