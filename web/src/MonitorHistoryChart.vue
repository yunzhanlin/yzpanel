<script setup lang="ts">
import { computed, ref, useId } from "vue";
import { formatPanelDateTime } from "./panelTime";
import {
  historyArea,
  historyKeyboardIndex,
  historySegments,
  historyValue,
  historyX,
  historyY,
  nearestHistoryIndex,
  plotHeight,
  plotWidth,
  type MonitorHistoryPoint,
  type MonitorSeries,
} from "./monitorHistory";

const props = defineProps<{
  title: string;
  points: MonitorHistoryPoint[];
  series: MonitorSeries[];
  scale: number;
  unit: string;
  unitScale?: number;
  range: string;
  percent?: boolean;
  emptyText?: string;
}>();
const id = useId(),
  focused = ref(false),
  pointerInside = ref(false);
const inspectionAt = defineModel<number | null>("inspectionAt", {
  default: null,
});
const index = computed(() =>
  inspectionAt.value == null || !props.points.length
    ? null
    : nearestHistoryIndex(
        props.points,
        (inspectionAt.value - props.points[0].sampled_at) /
          Math.max(
            1,
            props.points.at(-1)!.sampled_at - props.points[0].sampled_at,
          ),
      ),
);
function inspect(index: number | null) {
  inspectionAt.value =
    index == null ? null : (props.points[index]?.sampled_at ?? null);
}
const valueScale = computed(() => props.unitScale || 1);
const selected = computed(() =>
  index.value == null ? null : props.points[index.value] || null,
);
const selectedX = computed(() =>
  index.value == null ? 0 : historyX(props.points, index.value),
);
const visibleSeries = computed(() =>
  props.series.map((series) => ({
    ...series,
    segments: historySegments(props.points, series.key, props.scale),
  })),
);
const hasData = computed(() =>
  props.points.some((point) =>
    props.series.some((series) => historyValue(point, series.key) != null),
  ),
);
const selectedValues = computed(() =>
  selected.value
    ? props.series.map((series) => ({
        ...series,
        value: historyValue(selected.value!, series.key),
      }))
    : [],
);
const tooltipStyle = computed(() => ({
  left: `clamp(0px, calc(${(selectedX.value / plotWidth) * 100}% + 12px), calc(100% - 172px))`,
}));
function number(value: number | null): string {
  if (value == null) return "—";
  const scaled = value / valueScale.value;
  return scaled.toLocaleString("zh-CN", {
    maximumFractionDigits: scaled && scaled < 0.1 ? 3 : 1,
  });
}
const readout = computed(() =>
  selected.value
    ? `${time(selected.value.sampled_at, true)}，${selectedValues.value.map((series) => `${series.label}：${number(series.value)}${series.value == null ? "" : props.unit}`).join("，")}`
    : "",
);
function time(seconds: number, full = false): string {
  return formatPanelDateTime(
    seconds * 1000,
    full
      ? {
          year: "numeric",
          month: "2-digit",
          day: "2-digit",
          hour: "2-digit",
          minute: "2-digit",
          second: seconds % 60 ? "2-digit" : undefined,
          hour12: false,
        }
      : ["1h", "6h", "24h"].includes(props.range)
        ? { hour: "2-digit", minute: "2-digit", hour12: false }
        : { month: "2-digit", day: "2-digit" },
  ).replaceAll("/", "-");
}
function axisTime(tick: number): string {
  if (!props.points.length) return "";
  return time(
    props.points[0].sampled_at +
      ((props.points.at(-1)!.sampled_at - props.points[0].sampled_at) * tick) /
        6,
  );
}
function move(event: PointerEvent) {
  const bounds = (event.currentTarget as SVGElement).getBoundingClientRect();
  pointerInside.value = true;
  inspect(
    nearestHistoryIndex(
      props.points,
      (event.clientX - bounds.left) / Math.max(1, bounds.width),
    ),
  );
}
function leave() {
  pointerInside.value = false;
  if (!focused.value) inspect(null);
}
function focus() {
  focused.value = true;
  if (index.value == null) inspect(props.points.length - 1);
}
function blur() {
  focused.value = false;
  if (!pointerInside.value) inspect(null);
}
function keyboard(event: KeyboardEvent) {
  if (!["ArrowLeft", "ArrowRight", "Home", "End", "Escape"].includes(event.key))
    return;
  event.preventDefault();
  inspect(historyKeyboardIndex(event.key, index.value, props.points.length));
}
</script>

<template>
  <section
    class="panel-card monitor-history-chart"
    :class="{ 'percentage-chart': percent }"
  >
    <header>
      <div>
        <h2>{{ title }}</h2>
        <p v-if="!percent">单位：{{ unit }}</p>
      </div>
      <div class="history-legend">
        <span v-for="series in props.series" :key="series.key"
          ><i :style="{ backgroundColor: series.color }" />{{
            series.label
          }}</span
        >
      </div>
    </header>
    <div v-if="!hasData" class="history-empty">
      {{ emptyText || "正在积累后台样本，请稍后查看。" }}
    </div>
    <div v-else class="history-plot">
      <div class="history-y-axis" aria-hidden="true">
        <span v-for="tick in 5" :key="tick"
          >{{ number((scale * (5 - tick)) / 4) }}{{ percent ? "%" : "" }}</span
        >
      </div>
      <div class="history-canvas">
        <svg
          :viewBox="`0 0 ${plotWidth} ${plotHeight}`"
          preserveAspectRatio="none"
          tabindex="0"
          role="group"
          :aria-label="`${title}历史图；左右方向键逐点查看，Home/End 跳至首尾，Escape 关闭读数`"
          :aria-describedby="`${id}-readout`"
          @pointermove="move"
          @pointerleave="leave"
          @focus="focus"
          @blur="blur"
          @keydown="keyboard"
        >
          <defs>
            <linearGradient
              v-for="series in props.series"
              :id="`${id}-${series.key}`"
              :key="series.key"
              x1="0"
              y1="0"
              x2="0"
              y2="1"
            >
              <stop offset="0%" :stop-color="series.color" stop-opacity=".25" />
              <stop
                offset="100%"
                :stop-color="series.color"
                stop-opacity=".07"
              />
            </linearGradient>
          </defs>
          <line
            v-for="tick in 7"
            :key="`x${tick}`"
            :x1="((tick - 1) * plotWidth) / 6"
            y1="0"
            :x2="((tick - 1) * plotWidth) / 6"
            :y2="plotHeight"
            class="history-grid"
          />
          <line
            v-for="tick in 5"
            :key="`y${tick}`"
            x1="0"
            :y1="((tick - 1) * plotHeight) / 4"
            :x2="plotWidth"
            :y2="((tick - 1) * plotHeight) / 4"
            class="history-grid"
          />
          <g
            v-for="series in [...visibleSeries].reverse()"
            :key="`fill${series.key}`"
          >
            <template v-for="(segment, n) in series.segments" :key="n">
              <path
                v-if="historyArea(segment)"
                :d="historyArea(segment)!"
                :fill="`url(#${id}-${series.key})`"
              />
            </template>
          </g>
          <g v-for="series in visibleSeries" :key="series.key">
            <polyline
              v-for="(segment, n) in series.segments"
              :key="n"
              :points="segment"
              :stroke="series.color"
              class="history-line"
            />
          </g>
          <line
            v-if="selected"
            :x1="selectedX"
            y1="0"
            :x2="selectedX"
            :y2="plotHeight"
            class="history-crosshair"
          />
          <template v-if="selected">
            <template v-for="series in selectedValues" :key="series.key">
              <circle
                v-if="series.value != null"
                :cx="selectedX"
                :cy="historyY(series.value, scale)"
                r="4"
                :fill="series.color"
                stroke="white"
                stroke-width="1"
                vector-effect="non-scaling-stroke"
              />
            </template>
          </template>
        </svg>
        <div
          v-if="selected"
          class="history-tooltip"
          :style="tooltipStyle"
          aria-hidden="true"
        >
          <b>{{ time(selected.sampled_at, true) }}</b
          ><span v-for="series in selectedValues" :key="series.key"
            ><i :style="{ backgroundColor: series.color }" />{{
              series.label
            }}：{{ number(series.value)
            }}{{
              series.value == null ? "" : percent ? unit : ` ${unit}`
            }}</span
          >
        </div>
        <div class="history-x-axis" aria-hidden="true">
          <span v-for="tick in 7" :key="tick">{{ axisTime(tick - 1) }}</span>
        </div>
      </div>
    </div>
    <span
      :id="`${id}-readout`"
      class="history-readout"
      :aria-live="focused ? 'polite' : 'off'"
      aria-atomic="true"
      >{{ readout }}</span
    >
  </section>
</template>

<style scoped>
.monitor-history-chart {
  display: flex;
  flex-direction: column;
  min-width: 0;
  height: 100%;
  padding-bottom: 12px;
  overflow: hidden;
}
header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 8px;
  min-height: 62px;
  padding: 13px 16px 8px;
  box-sizing: border-box;
}
.percentage-chart header {
  min-height: 56px;
}
h2 {
  margin: 0;
  color: #10213a;
  font-size: 18px;
  line-height: 24px;
}
header p {
  margin: 2px 0 0;
  color: #526780;
  font-size: 14px;
  line-height: 18px;
}
.history-legend {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 12px;
  padding-top: 8px;
  color: #526780;
  font-size: 14px;
  line-height: 16px;
}
.history-legend span,
.history-tooltip span {
  display: flex;
  align-items: center;
  gap: 7px;
  white-space: nowrap;
}
.history-legend i,
.history-tooltip i {
  width: 8px;
  height: 8px;
  flex: none;
  border-radius: 50%;
}
.history-plot {
  display: grid;
  grid-template-columns: 36px minmax(0, 1fr);
  margin: 0 16px;
  min-height: 0;
  flex: 1;
  padding-bottom: 20px;
}
.history-y-axis {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  align-items: flex-start;
  color: #526780;
  font-size: 12px;
  position: relative;
}
.history-y-axis span {
  line-height: 0;
  font-variant-numeric: tabular-nums;
}
.history-canvas {
  position: relative;
  min-width: 0;
  min-height: 0;
}
svg {
  display: block;
  width: 100%;
  height: 100%;
  overflow: visible;
}
svg:focus-visible {
  outline: 2px solid #00b05c;
  outline-offset: 4px;
  border-radius: 2px;
}
.history-grid {
  stroke: #e9eff6;
  stroke-width: 1;
  vector-effect: non-scaling-stroke;
}
.history-line {
  fill: none;
  stroke-width: 1.6;
  vector-effect: non-scaling-stroke;
}
.history-crosshair {
  stroke: #879ab5;
  stroke-width: 1;
  stroke-dasharray: 3 3;
  vector-effect: non-scaling-stroke;
}
.history-x-axis {
  display: flex;
  justify-content: space-between;
  position: absolute;
  top: 100%;
  left: 0;
  right: 0;
  padding-top: 8px;
  color: #526780;
  font-size: 12px;
  line-height: 14px;
}
.history-x-axis span {
  white-space: nowrap;
}
.history-x-axis span:first-child {
  transform: translateX(-25%);
}
.history-x-axis span:last-child {
  transform: translateX(20%);
}
.history-tooltip {
  position: absolute;
  top: 4px;
  z-index: 2;
  display: grid;
  gap: 5px;
  padding: 10px 12px;
  width: 172px;
  box-sizing: border-box;
  border: 1px solid #e5eaf1;
  border-radius: 5px;
  color: #344760;
  background: #fff;
  box-shadow: 0 2px 8px #18365818;
  font-size: 12px;
  pointer-events: none;
}
.history-tooltip b {
  font-weight: 400;
  color: #677c98;
  white-space: nowrap;
}
.history-empty {
  flex: 1;
  display: grid;
  place-items: center;
  padding: 16px;
  font-size: 13px;
  color: #71829a;
  text-align: center;
}
.history-readout {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}
:global(html.dark .monitor-history-chart h2) {
  color: #e3ebf7;
}
:global(html.dark .monitor-history-chart .history-legend),
:global(html.dark .monitor-history-chart header p),
:global(html.dark .monitor-history-chart .history-y-axis),
:global(html.dark .monitor-history-chart .history-x-axis),
:global(html.dark .monitor-history-chart .history-empty) {
  color: #a5b6ce;
}
:global(html.dark .monitor-history-chart .history-grid) {
  stroke: #314154;
}
:global(html.dark .monitor-history-chart .history-tooltip) {
  background: #202c3b;
  border-color: #40526b;
  color: #e3ebf7;
}
:global(html.dark .monitor-history-chart .history-tooltip b) {
  color: #a5b6ce;
}
@media (max-width: 600px) {
  header {
    padding: 12px;
    gap: 6px;
  }
  h2 {
    font-size: 16px;
  }
  .history-legend {
    font-size: 11px;
    gap: 8px;
  }
  .history-plot {
    margin: 0 12px;
  }
  .history-x-axis {
    font-size: 10px;
  }
  .history-tooltip {
    font-size: 11px;
    padding: 8px;
    width: 172px;
  }
}
</style>
