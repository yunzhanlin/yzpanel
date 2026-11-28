<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId } from "vue";
import { formatTrafficBytes, trafficAxis, trafficAxisLabel, trafficX, trafficY, type SiteTrafficDay } from "./siteTrafficChart";

const props = defineProps<{ days: SiteTrafficDay[]; partial?: boolean; staleLabel?: string }>();
const root = ref<HTMLElement | null>(null), width = ref(620), selected = ref<number | null>(null);
const id = useId(), pointerInside = ref(false), focused = ref(false);
let resize: ResizeObserver | undefined;
onMounted(() => {
  resize = new ResizeObserver(([entry]) => { if (entry?.contentRect.width) width.value = Math.max(200, entry.contentRect.width); });
  if (root.value) resize.observe(root.value);
});
onUnmounted(() => resize?.disconnect());
const bytesAxis = computed(() => trafficAxis(props.days, "bytes"));
const requestsAxis = computed(() => trafficAxis(props.days, "requests"));
const x = (index: number) => trafficX(index, props.days.length, width.value);
const y = (field: "bytes" | "requests", index: number) => trafficY(props.days[index][field], field === "bytes" ? bytesAxis.value : requestsAxis.value);
const line = (field: "bytes" | "requests") => props.days.map((_, index) => `${x(index)},${y(field, index)}`).join(" ");
const area = (field: "bytes" | "requests") => `${x(0)},110 ${line(field)} ${x(props.days.length - 1)},110`;
const current = computed(() => selected.value == null ? null : props.days[selected.value] || null);
const tooltipLeft = computed(() => `${Math.max(0, Math.min(width.value - 176, x(selected.value ?? 0) - 70))}px`);
const labelEvery = computed(() => width.value < 420 ? 2 : 1);
function focusPoint(index: number) {
  root.value?.querySelectorAll<SVGRectElement>("[data-traffic-hit]")[Math.max(0, Math.min(props.days.length - 1, index))]?.focus();
}
function leave() { pointerInside.value = false; if (!focused.value) selected.value = null; }
function blur() { focused.value = false; if (!pointerInside.value) selected.value = null; }
</script>

<template>
  <div ref="root" class="site-traffic-plot" @mouseleave="leave">
    <div class="site-traffic-units">
      <span>流量（{{ bytesAxis.unit }}）</span><span>请求（{{ requestsAxis.unit }}）</span>
    </div>
    <div v-if="partial || staleLabel" class="site-traffic-read-status" role="status">
      <span v-if="partial">部分日志</span><span v-if="staleLabel">读取失败，显示上次数据（{{ staleLabel }}）</span>
    </div>
    <div v-if="current" class="site-chart-tooltip" :style="{ left: tooltipLeft }" role="status" aria-live="polite">
      <strong>{{ current.date }}</strong>
      <span><i class="green-dot" />流量：{{ formatTrafficBytes(current.bytes) }}</span>
      <span><i class="blue-dot" />请求：{{ current.requests.toLocaleString('zh-CN') }} 次</span>
    </div>
    <svg :viewBox="`0 0 ${width} 145`" role="img" :aria-label="`最近七天的流量与请求趋势，左轴流量（${bytesAxis.unit}），右轴请求（${requestsAxis.unit}）${staleLabel ? '，上次读取的数据' : ''}`">
      <defs>
        <linearGradient :id="`${id}-bytes`" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="#0ca956" stop-opacity=".18" /><stop offset="100%" stop-color="#0ca956" stop-opacity=".01" /></linearGradient>
        <linearGradient :id="`${id}-requests`" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="#1674e8" stop-opacity=".13" /><stop offset="100%" stop-color="#1674e8" stop-opacity=".01" /></linearGradient>
      </defs>
      <g aria-hidden="true" pointer-events="none">
        <path v-for="index in 5" :key="`grid-${index}`" :d="`M46 ${14 + (index - 1) * 24} H${width - 50}`" stroke="#e5edf6" />
        <path v-for="(day, index) in days" :key="`grid-${day.date}`" :d="`M${x(index)} 14 V110`" stroke="#eaf0f7" />
        <text v-for="(tick, index) in bytesAxis.ticks" :key="`bytes-${index}`" class="site-traffic-left-tick" x="39" :y="18 + index * 24" text-anchor="end">{{ trafficAxisLabel(tick) }}</text>
        <text v-for="(tick, index) in requestsAxis.ticks" :key="`requests-${index}`" class="site-traffic-right-tick" :x="width - 43" :y="18 + index * 24">{{ trafficAxisLabel(tick) }}</text>
        <polygon :points="area('bytes')" :fill="`url(#${id}-bytes)`" /><polygon :points="area('requests')" :fill="`url(#${id}-requests)`" />
        <polyline :points="line('bytes')" fill="none" stroke="#08a856" stroke-width="2" /><polyline :points="line('requests')" fill="none" stroke="#1975e8" stroke-width="1.5" />
        <template v-for="(day, index) in days" :key="`point-${day.date}`">
          <circle :cx="x(index)" :cy="y('bytes', index)" r="3.5" fill="#08a856" stroke="white" stroke-width="1.25" />
          <circle :cx="x(index)" :cy="y('requests', index)" r="3.5" fill="#1975e8" stroke="white" stroke-width="1.25" />
          <text v-if="index % labelEvery === 0 || index === days.length - 1" :x="x(index)" y="137" text-anchor="middle">{{ day.date.slice(5) }}</text>
        </template>
        <line v-if="current && selected != null" :x1="x(selected)" y1="10" :x2="x(selected)" y2="110" stroke="#8fa7bd" stroke-dasharray="3 3" />
      </g>
      <rect v-for="(day, index) in days" :key="`hit-${day.date}`" data-traffic-hit :x="index === 0 ? 40 : (x(index - 1) + x(index)) / 2" y="6" :width="days.length === 1 ? width - 84 : index === 0 ? (x(1) - x(0)) / 2 + 6 : index === days.length - 1 ? (x(index) - x(index - 1)) / 2 + 6 : x(index) - x(index - 1)" height="109" fill="transparent" tabindex="0" role="button" :aria-label="`${day.date} 流量 ${formatTrafficBytes(day.bytes)}，请求 ${day.requests} 次`" @mouseenter="pointerInside = true; selected = index" @focus="focused = true; selected = index" @blur="blur" @click="selected = index" @keydown.left.prevent="focusPoint(index - 1)" @keydown.right.prevent="focusPoint(index + 1)" @keydown.home.prevent="focusPoint(0)" @keydown.end.prevent="focusPoint(days.length - 1)" @keydown.enter.prevent="selected = index" @keydown.space.prevent="selected = index" @keydown.esc.prevent="selected = null" />
    </svg>
  </div>
</template>

<style scoped>
.site-traffic-plot { position: relative; }
.site-traffic-units { display: flex; justify-content: space-between; gap: 8px; min-height: 17px; padding-inline: 16px 0; color: var(--panel-muted, #667894); font-size: 12px; }
.site-traffic-read-status { display: flex; flex-wrap: wrap; gap: 6px; color: var(--panel-muted, #667894); font-size: 12px; }
.site-chart-tooltip { transform: none; max-width: 100%; }
svg { overflow: visible; }
</style>
