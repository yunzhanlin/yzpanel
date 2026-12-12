<script setup lang="ts">
import { computed, ref } from "vue";
import { formatPanelDateTime } from "./panelTime";

interface Point { at: string; pv: number; uv: number; addresses?: number; new_visitors?: number }
const props = defineProps<{ points: Point[]; granularity?: "hour" | "day"; from?: string; to?: string; trafficOnly?: boolean }>();
const metrics = [
  { key: "pv", label: "浏览量 PV", color: "#20a53a" },
  { key: "uv", label: "访客 UV", color: "#1677ff" },
  { key: "addresses", label: "匿名 IP 摘要", color: "#a56915" },
  { key: "new_visitors", label: "新访客", color: "#8358be" },
] as const;
const selected = ref<(typeof metrics)[number]["key"][]>(["pv", "uv"]);
const visibleMetrics = computed(() => props.trafficOnly ? metrics.slice(0, 2) : metrics);
const readableMetrics = computed(() => visibleMetrics.value.filter(item => selected.value.includes(item.key)));
const active = ref<number>();
const xMin = 35, xMax = 722, yMin = 17, yMax = 150;
const points = computed(() => {
  const current = new Map(props.points.map(point => [Date.parse(point.at), point]));
  const unit = props.granularity === "day" ? 86400000 : 3600000;
  const start = Math.floor(Date.parse(props.from || "") / unit) * unit;
  const end = Date.parse(props.to || "");
  if (!Number.isFinite(start) || !Number.isFinite(end) || (end - start) / unit > 93) return props.points;
  const rows: Point[] = [];
  for (let time = start; time < end; time += unit) {
    rows.push(current.get(time) ?? { at: new Date(time).toISOString(), pv: 0, uv: 0, addresses: 0, new_visitors: 0 });
  }
  return rows;
});
const maximum = computed(() => Math.max(1, ...points.value.flatMap(point => readableMetrics.value.map(({ key }) => point[key] ?? 0))));
const x = (index: number) => points.value.length <= 1 ? (xMin + xMax) / 2 : xMin + index * (xMax - xMin) / (points.value.length - 1);
const y = (value: number) => yMax - (yMax - yMin) * value / maximum.value;
const ticks = computed(() => Array.from(new Set([0, Math.floor((points.value.length-1)/2), points.value.length-1])).filter(n => n >= 0));
const activePoint = computed(() => active.value === undefined ? undefined : points.value[active.value]);
const dateLabel = (stamp: string) => props.granularity === "day" ? stamp.slice(5, 10) : stamp.slice(11, 16);
</script>

<template>
  <section class="analytics-trend" aria-label="访问趋势">
    <h4>访问趋势 <small>UTC {{ granularity === 'day' ? '按天' : '按小时' }}</small></h4>
    <el-checkbox-group v-model="selected" aria-label="趋势指标">
      <el-checkbox v-for="item in visibleMetrics" :key="item.key" :value="item.key" :label="item.label" />
    </el-checkbox-group>
    <svg v-if="points.length && selected.length" viewBox="0 0 750 182" role="img" aria-label="网站访问趋势图">
      <line v-for="fraction in [0, .25, .5, .75, 1]" :key="fraction" :x1="xMin" :x2="xMax" :y1="y(maximum * fraction)" :y2="y(maximum * fraction)" stroke="var(--el-border-color)" />
      <template v-for="item in visibleMetrics" :key="item.key">
        <template v-if="selected.includes(item.key)">
          <polyline fill="none" :stroke="item.color" stroke-width="2.5" vector-effect="non-scaling-stroke"
            :points="points.map((point, index) => `${x(index)},${y(point[item.key] ?? 0)}`).join(' ')" />
          <circle v-if="points.length === 1" :cx="x(0)" :cy="y(points[0][item.key] ?? 0)" r="3" :fill="item.color" />
        </template>
      </template>
      <text v-for="index in ticks" :key="index" :x="x(index)" y="170" text-anchor="middle" fill="currentColor" font-size="12">{{ dateLabel(points[index].at) }}</text>
      <rect v-for="(point, index) in points" :key="point.at" :x="x(index) - Math.min(22, 343 / Math.max(1, points.length - 1))"
        y="10" :width="Math.min(44, 686 / Math.max(1, points.length - 1))" height="145"
        fill="transparent" @mouseenter="active = index" @mouseleave="active = undefined">
        <title>{{ point.at }} · {{ readableMetrics.map(item => `${item.label} ${point[item.key]}`).join(' · ') }}</title>
      </rect>
    </svg>
    <p v-if="activePoint" class="analytics-trend-point">{{ formatPanelDateTime(activePoint.at) }} ·
      {{ readableMetrics.map(item => `${item.label} ${activePoint![item.key]}`).join(' · ') }}</p>
    <p v-else class="analytics-trend-point">{{ !selected.length ? '请选择至少一个指标' : !points.length ? '此时间范围没有访问趋势数据' : '选择图中时间点查看精确读数' }}</p>
    <details v-if="points.length && selected.length">
      <summary>查看趋势数据表</summary>
      <el-table :data="points" max-height="270">
        <el-table-column prop="at" label="UTC 时间" min-width="175" />
        <el-table-column v-for="item in readableMetrics" :key="item.key" :prop="item.key" :label="item.label" min-width="90" />
      </el-table>
    </details>
  </section>
</template>

<style scoped>
.analytics-trend { margin: 12px 0; padding: 14px; border: 1px solid var(--el-border-color); border-radius: 8px; }
h4 { margin: 0 0 6px; }
h4 small, .analytics-trend-point { color: var(--el-text-color-secondary); font-size: 12px; }
svg { display: block; width: 100%; max-height: 260px; }
.analytics-trend-point { min-height: 18px; margin: 3px 0 8px; }
summary { cursor: pointer; }
</style>
