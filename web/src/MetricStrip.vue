<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";
import { sampleCSV, type Column, type Sample } from "./serviceSamples";

const props = defineProps<{ title: string; columns: readonly Column[]; samples: Sample[] }>();
const selected = ref(0);
const cursor = ref<number>();
const column = computed(() => props.columns[selected.value]);
const rows = computed(() => props.samples.map(row => row.values[selected.value] ?? null));
const validCount = computed(() => rows.value.filter(v => v !== null).length);
const peak = computed(() => Math.max(0, ...rows.value.map(v => v ?? 0)));
const focus = computed(() => cursor.value ?? rows.value.length - 1);
watch(() => [props.samples, selected.value], () => { cursor.value = undefined; });
function number(value: number | null | undefined, index: number) {
  if (value == null || !Number.isFinite(value)) return "—";
  return value.toLocaleString("zh-CN", { maximumFractionDigits: props.columns[index][1] === "个" ? 0 : 2 });
}
function x(i: number) {
  const first = props.samples[0].at, span = props.samples.at(-1)!.at - first;
  return span > 0 ? 4 + 592 * (props.samples[i].at - first) / span : 4;
}
const y = (v: number) => 78 - 72 * v / Math.max(peak.value, 0.01);
const lines = computed(() => rows.value.map((v,i) => v === null ? "" :
  (i === 0 || rows.value[i-1] === null ? "M" : "L") + x(i) + " " + y(v)).join(" "));
function inspect(e: PointerEvent) {
  const rect = (e.currentTarget as SVGElement).getBoundingClientRect();
  const position = (e.clientX - rect.left) / rect.width * 600;
  cursor.value = props.samples.reduce((best,_,i) => Math.abs(x(i)-position) < Math.abs(x(best)-position) ? i : best, 0);
}
function move(delta: number) {
  cursor.value = Math.max(0, Math.min(rows.value.length-1, focus.value+delta));
}
function download() {
  const data = sampleCSV(props.columns,props.samples);
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob(["\uFEFF",data],{type:"text/csv;charset=utf-8"}));
  link.download = props.title + "-采样.csv";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}
</script>
<template>
  <figure v-if="samples.length" :aria-label="title + '负载采样'">
    <div class="series">
      <button v-for="([name,unit],i) in columns" :key="name" type="button" :aria-pressed="selected===i" @click="selected=i">
        {{name}}<strong>{{number(samples.at(-1)?.values[i],i)}} <small>{{unit}}</small></strong>
      </button>
    </div>
    <svg v-if="validCount > 1" tabindex="0" role="img" :aria-label="column[0]+'趋势，左右方向键逐点查看'"
      viewBox="0 0 600 84" preserveAspectRatio="none" @pointermove="inspect" @pointerleave="cursor=undefined"
      @keydown.left.prevent="move(-1)" @keydown.right.prevent="move(1)" @blur="cursor=undefined">
      <path d="M0 6H600 M0 42H600 M0 78H600" stroke="var(--line)" />
      <path :d="lines" stroke="currentColor" stroke-width="2" fill="none" vector-effect="non-scaling-stroke"/>
      <line v-if="cursor!==undefined" :x1="x(focus)" :x2="x(focus)" y1="0" y2="84" stroke="currentColor" stroke-dasharray="3 4"/>
      <template v-for="(v,i) in rows" :key="i">
        <circle v-if="v!==null" :cx="x(i)" :cy="y(v)" :r="i===focus?3.5:1.6" fill="currentColor"/>
      </template>
    </svg>
    <p v-else>{{samples.length===1 || validCount===1 ? '等待下一次采样。可开启自动采样或手动刷新。' : '当前指标暂无有效样本。'}}</p>
    <figcaption>
      <span aria-live="polite">{{formatPanelDateTime(samples[focus].at)}} · {{column[0]}} {{number(rows[focus],selected)}} {{column[1]}}</span>
      <span>峰值 {{validCount ? number(peak,selected) : '—'}} · 有效 {{validCount}} / {{samples.length}} 次</span>
      <el-button link type="primary" @click="download">导出采样</el-button>
    </figcaption>
  </figure>
</template>
<style scoped>
figure {margin:12px 0;font-variant-numeric:tabular-nums}
.series {display:grid;grid-template-columns:repeat(auto-fit,minmax(108px,1fr));border-block:1px solid var(--line)}
button:not(.el-button) {font:inherit;text-align:left;padding:8px 10px;color:var(--mute);background:transparent;border:0;border-bottom:2px solid transparent;cursor:pointer;overflow-wrap:anywhere}
button[aria-pressed=true] {background:var(--soft);border-bottom-color:var(--accent);color:var(--accent)}
strong {display:block;color:var(--ink);font-size:17px}
small {font-size:12px;font-weight:400;color:var(--mute)}
svg {display:block;width:100%;height:96px;color:var(--accent);margin:10px 0;cursor:crosshair}
figcaption {display:flex;flex-wrap:wrap;align-items:center;gap:4px 14px;font-size:12px;color:var(--mute)}
figcaption button {margin-left:auto}
p {font-size:12px;margin:8px 0;color:var(--mute)}
@media(min-width:761px){
 .series:has(> button:nth-child(8)){grid-template-columns:repeat(4,minmax(0,1fr))}
 .series:has(> button:nth-child(9)){grid-template-columns:repeat(5,minmax(0,1fr))}
}
@media(max-width:760px){
 .series{grid-template-columns:repeat(3,minmax(0,1fr))}
 strong{font-size:15px}
 button:not(.el-button){padding:6px 4px;font-size:12px}
}
@media(max-width:360px){.series:has(button:nth-child(4)){grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
