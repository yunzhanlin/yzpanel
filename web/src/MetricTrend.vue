<script setup lang="ts">
import { computed } from "vue";
import type { MonitorHistoryPoint } from "./monitorHistory";
import {
  historySegments,
  plotHeight,
  plotWidth,
  historyArea,
} from "./monitorHistory";
const props = defineProps<{
  points: MonitorHistoryPoint[];
  field: "cpu_percent" | "memory_percent";
}>();
const segments = computed(() =>
  historySegments(props.points, props.field, 100),
);
</script>
<template>
  <svg
    v-if="points.length > 1"
    aria-hidden="true"
    class="metric-trend"
    :class="field"
    :viewBox="'0 0 ' + plotWidth + ' ' + plotHeight"
    preserveAspectRatio="none"
  >
    <g v-for="(line, i) in segments" :key="i">
      <path
        v-if="historyArea(line)"
        :d="historyArea(line)!"
        fill="currentColor"
        opacity=".1"
      />
      <polyline
        :points="line"
        fill="none"
        stroke="currentColor"
        stroke-width="1.8"
        vector-effect="non-scaling-stroke"
      />
    </g>
  </svg>
</template>
<style scoped>
.metric-trend {
  display: block;
  position: absolute;
  right: 8%;
  width: 40%;
  height: 54%;
  bottom: 13%;
  color: #00ae55;
}
.memory_percent {
  color: #237dff;
}
@media (max-width: 1150px) {
  .metric-trend {
    height: 47%;
    width: 34%;
    right: 6%;
    bottom: 35%;
  }
}
@media (max-width: 360px) {
  .metric-trend {
    width: 28%;
    right: 4%;
  }
}
</style>
