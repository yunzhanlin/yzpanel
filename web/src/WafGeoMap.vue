<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from "vue";
import world from "./wafWorld.json";
import { formatPanelDateTime } from "./panelTime";
import { wafDraft, wafReportScope, wafReportSearch, wafReportShortcuts, type WAFRange } from "./wafReportScope";

type API = <T>(path: string, method?: string, body?: unknown, key?: string, signal?: AbortSignal) => Promise<T>;
type Coordinates = [number, number];
type Plane = { x: number; y: number; depth: number };
type LocationCount = { name: string; count: number };
interface LocationReport {
  locations?: LocationCount[];
  location_release: string;
  location_unknown?: number;
  partial: boolean;
  total: number;
}
const props = defineProps<{ api: API; active: boolean; actor?: string }>();
const mapElement = ref<HTMLCanvasElement>();
const mode = ref<"planar" | "globe">("planar");
const range = ref<[Date, Date]>();
const summary = ref<{ data: LocationReport; window: WAFRange }>();
const occupied = ref(false);
const error = ref("");
const selected = ref("");
const view = ref<Coordinates>([102, 26]);
let pending: AbortController | undefined;
let repaint = 0;
let pointer: Coordinates | undefined;

const width = 880, height = 410;
const radius = 193;
const labels = new Intl.DisplayNames(["zh-CN"], { type: "region" });
const names = (code: string) => labels.of(code) || code;
const rows = computed(() => summary.value?.data.locations || []);
const weights = computed(() => new Map(rows.value.map(item => [item.name, item.count])));
const maximum = computed(() => Math.max(1, ...rows.value.map(row => row.count)));
const selectedCount = computed(() => weights.value.get(selected.value));
const degrees = Math.PI / 180;

function project(point: number[]): Plane {
  if (mode.value === "planar") return { x: (point[0] + 180) / 360 * width, y: (90 - point[1]) / 180 * height, depth: 1 };
  const lon = (point[0] - view.value[0]) * degrees, lat = point[1] * degrees, centre = view.value[1] * degrees;
  const east = Math.cos(lat) * Math.sin(lon);
  const front = Math.cos(lat) * Math.cos(lon);
  const north = Math.cos(centre) * Math.sin(lat) - Math.sin(centre) * front;
  const depth = Math.sin(centre) * Math.sin(lat) + Math.cos(centre) * front;
  return { x: width / 2 + east * radius, y: height / 2 - north * radius, depth };
}

function visibleRings(ring: number[][]) {
  const points = ring.map(project);
  if (mode.value === "planar") return points;
  const clipped: Plane[] = [];
  for (let i = 0; i < points.length; i++) {
    const point = points[i], previous = points[(i + points.length - 1) % points.length];
    if ((point.depth >= 0) !== (previous.depth >= 0)) {
      const f = previous.depth / (previous.depth - point.depth);
      clipped.push({ x: previous.x + (point.x - previous.x) * f, y: previous.y + (point.y - previous.y) * f, depth: 0 });
    }
    if (point.depth >= 0) clipped.push(point);
  }
  return clipped;
}

function paint() {
  const ctx = mapElement.value?.getContext("2d");
  if (!ctx) return;
  ctx.clearRect(0, 0, width, height);
  ctx.save();
  ctx.fillStyle = "#e6f1f5";
  if (mode.value === "globe") {
    ctx.beginPath(); ctx.arc(width / 2, height / 2, radius, 0, 2 * Math.PI); ctx.clip();
  }
  ctx.fillRect(0, 0, width, height);
  ctx.lineWidth = 0.5;
  ctx.strokeStyle = "#f2f8f7";
  for (const feature of world) {
    const count = weights.value.get(feature.code) || 0;
    const weight = Math.sqrt(count / maximum.value);
    ctx.fillStyle = count ? `rgba(9,124,103,${0.30 + 0.65 * weight})` : "#c9d9d4";
    if (feature.code && selected.value === feature.code) ctx.fillStyle = "#125d53";
    for (const polygon of feature.shapes) {
      ctx.beginPath();
      for (const ring of polygon) {
        const points = visibleRings(ring);
        if (points.length < 3) continue;
        ctx.moveTo(points[0].x, points[0].y);
        for (const point of points.slice(1)) ctx.lineTo(point.x, point.y);
        ctx.closePath();
      }
      ctx.fill("evenodd");
      ctx.stroke();
    }
    if (count && feature.point) {
      const origin = project(feature.point);
      if (origin.depth < 0) continue;
      ctx.beginPath();
      ctx.arc(origin.x, origin.y, 3 + 10 * weight, 0, 2 * Math.PI);
      ctx.fillStyle = "rgba(213, 89, 36, 0.73)";
      ctx.fill();
    }
  }
  ctx.restore();
}

function schedulePaint() {
  if (repaint) return;
  repaint = requestAnimationFrame(() => { repaint = 0; paint(); });
}
function rotate(dx: number, dy: number) {
  view.value = [((view.value[0] + dx + 540) % 360) - 180, Math.max(-75, Math.min(75, view.value[1] + dy))];
  schedulePaint();
}
function selectArea(code: string) {
  selected.value = code;
  const location = world.find(feature => feature.code === code)?.point;
  if (location?.length === 2) view.value = [location[0], location[1]];
  schedulePaint();
}
function keyRotate(event: KeyboardEvent) {
  const direction: Record<string, Coordinates> = { ArrowLeft: [-10, 0], ArrowRight: [10, 0], ArrowUp: [0, 10], ArrowDown: [0, -10] };
  if (mode.value !== "globe" || !Object.hasOwn(direction, event.key)) return;
  event.preventDefault();
  rotate(...direction[event.key]);
}
function startDrag(event: PointerEvent) {
  if (mode.value !== "globe") return;
  (event.currentTarget as HTMLElement).setPointerCapture(event.pointerId);
  pointer = [event.clientX, event.clientY];
}
function drag(event: PointerEvent) {
  if (!pointer || mode.value !== "globe") return;
  rotate((pointer[0] - event.clientX) * 0.45, (event.clientY - pointer[1]) * 0.4);
  pointer = [event.clientX, event.clientY];
}
function stopRead() {
  pending?.abort();
  pending = undefined;
  occupied.value = false;
}
async function refresh() {
  if (!props.active || !props.actor || occupied.value) return;
  const current = new AbortController();
  pending = current;
  occupied.value = true;
  error.value = "";
  try {
    const draft = wafDraft({ site_id: "", ip: "", rule: "", action: "block" }, range.value);
    const page = 1, limit = 1;
    const query = "/software/nginx-waf/report?geography=1&" + wafReportSearch(draft, page, limit);
    const value = await props.api<LocationReport>(query, "GET", undefined, undefined, current.signal);
    if (pending !== current) return;
    const window = wafReportScope(value, draft, page, limit);
    const entries = value?.locations || [];
    const unknown = value?.location_unknown ?? 0;
    if (!window || !/^\d{4}-\d{2}$/.test(value.location_release) || !Array.isArray(entries) ||
        !Number.isSafeInteger(unknown) || unknown < 0 || entries.some(row => !/^[A-Z]{2}$/.test(row.name) || !Number.isSafeInteger(row.count) || row.count <= 0) ||
        new Set(entries.map(row => row.name)).size !== entries.length || entries.reduce((total, row) => total + row.count, unknown) !== value.total) {
      throw new Error("地区分布与已核对的拦截范围不一致");
    }
    summary.value = { data: value, window };
    if (!entries.some(row => row.name === selected.value)) selected.value = "";
  } catch (cause) {
    if (pending === current) error.value = (cause as Error).message;
  } finally {
    if (pending === current) stopRead();
  }
}
watch([() => props.active, () => props.actor], ([active], old) => {
  stopRead();
  if (old?.length && old[1] !== props.actor) { summary.value = undefined; selected.value = ""; }
  if (active) { void nextTick(schedulePaint); void refresh(); }
}, { immediate: true });
watch([summary, mode], () => { pointer = undefined; schedulePaint(); }, { flush: "post" });
onUnmounted(() => { stopRead(); if (repaint) cancelAnimationFrame(repaint); });
</script>

<template>
  <section class="waf-map" aria-label="攻击地图">
    <div class="waf-map-toolbar">
      <el-radio-group v-model="mode" size="small" aria-label="地图视角">
        <el-radio-button value="planar">平面</el-radio-button>
        <el-radio-button value="globe">地球</el-radio-button>
      </el-radio-group>
      <el-date-picker v-model="range" type="datetimerange" :shortcuts="wafReportShortcuts" start-placeholder="开始时间" end-placeholder="结束时间"/>
      <el-button :loading="occupied" @click="refresh">查询分布</el-button>
    </div>
    <p v-if="summary">{{ formatPanelDateTime(summary.window.from) }} 至 {{ formatPanelDateTime(summary.window.to) }} · {{ summary.data.total }} 条拦截 · {{ summary.data.location_unknown || 0 }} 条地区未知</p>
    <el-alert v-if="error" :title="error" type="error" :closable="false"/>
    <p v-if="summary?.data.partial">统计覆盖有界日志快照，更早事件未计入。</p>
    <div class="waf-map-layout">
      <canvas ref="mapElement" :width="width" :height="height" tabindex="0" aria-label="拦截来源地区地图。地球模式可拖动或用方向键旋转"
        @keydown="keyRotate" @pointerdown="startDrag" @pointermove="drag" @pointerup="pointer = undefined" @pointercancel="pointer = undefined"/>
      <el-table :data="rows" size="small" max-height="410" :empty-text="summary ? '该范围无已定位拦截' : '等待核对地区分布'">
        <el-table-column label="近似地区" min-width="112" show-overflow-tooltip><template #default="{row}">
          <el-button link type="primary" @click="selectArea(row.name)">{{ names(row.name) }}</el-button>
        </template></el-table-column>
        <el-table-column label="拦截数" prop="count" width="82"/>
      </el-table>
    </div>
    <p v-if="selectedCount !== undefined">{{ names(selected) }} · {{ selectedCount }} 条</p>
    <p>IP 网络归属由 <a href="https://db-ip.com/" target="_blank" rel="noopener noreferrer">DB-IP Lite</a> 提供，数据许可 <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener noreferrer">CC BY 4.0</a><span v-if="summary"> · {{ summary.data.location_release }}</span>。地图轮廓来自 <a href="https://www.naturalearthdata.com/" target="_blank" rel="noopener noreferrer">Natural Earth</a>。</p>
  </section>
</template>

<style scoped>
.waf-map-toolbar { display:flex; align-items:center; flex-wrap:wrap; gap:8px; }
.waf-map-toolbar > :deep(.el-date-editor) { max-width:100%; }
.waf-map-layout { display:grid; grid-template-columns:minmax(0, 3fr) minmax(200px, 1fr); gap:12px; align-items:start; }
.waf-map-layout canvas { display:block; width:100%; height:auto; min-width:0; touch-action:pan-y; border-radius:8px; }
.waf-map-layout canvas:focus-visible { outline:2px solid var(--el-color-primary); outline-offset:2px; }
.waf-map p { color:var(--el-text-color-secondary); }
@media(max-width:780px) { .waf-map-layout { grid-template-columns:1fr; } }
</style>
