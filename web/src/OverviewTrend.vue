<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from "vue";
import MonitorHistoryChart from "./MonitorHistoryChart.vue";
import type { MonitorHistoryPoint } from "./monitorHistory";
const props = defineProps<{
  samples: { time: number; memory: number | null; cpu: number | null }[];
  historyAllowed: boolean;
  api: <T>(path: string) => Promise<T>;
}>();
const points = ref<MonitorHistoryPoint[]>([]);
const list = computed(() =>
  points.value.some((p) => p.samples > p.failures)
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
    points.value =
      (
        await props.api<{ points: MonitorHistoryPoint[] }>(
          "/monitor/history?range=1h",
        )
      ).points || [];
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
      points.some((p) => p.samples > p.failures)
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
    empty-text="正在采集样本"
  />
</template>
