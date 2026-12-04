<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";
import { PanelResponseError } from "./readJSONResponse";

type API = <T>(path: string, method?: string, body?: unknown, key?: string, signal?: AbortSignal) => Promise<T>;
interface Sample { end: string; seconds: number[]; sites: number; read: number; partial: boolean }
const props = defineProps<{ api: API; active: boolean; actor?: string }>();
const sample = ref<Sample>();
const error = ref("");
let request: AbortController | undefined;
let timer: ReturnType<typeof setTimeout> | undefined;

const count = (value: unknown): value is number => Number.isSafeInteger(value) && Number(value) >= 0;
function validSample(value: Sample) {
  return value && typeof value.end === "string" && Number.isFinite(Date.parse(value.end)) &&
    Array.isArray(value.seconds) && value.seconds.length === 20 && value.seconds.every(count) &&
    count(value.sites) && count(value.read) && value.read <= value.sites && typeof value.partial === "boolean";
}
const available = computed(() => !!sample.value?.read);
const qps = computed(() => {
  if (!available.value || !sample.value) return undefined;
  return (sample.value.seconds.slice(-10).reduce((sum, value) => sum + value, 0) / 10).toFixed(1);
});
const chart = computed(() => {
  if (!sample.value || !available.value) return [];
  const end = Date.parse(sample.value.end);
  const max = Math.max(1, ...sample.value.seconds);
  return sample.value.seconds.map((requests, index) => ({
    at: end - (20 - index) * 1000,
    requests,
    height: requests ? Math.max(4, requests / max * 100) : 0,
  }));
});

function stop() {
  request?.abort();
  request = undefined;
  if (timer) clearTimeout(timer);
  timer = undefined;
}
async function refresh() {
  if (!props.active || !props.actor) return;
  const current = new AbortController();
  request = current;
  let supported = true;
  try {
    const result = await props.api<Sample>("/software/nginx-waf/traffic", "GET", undefined, undefined, current.signal);
    if (request !== current) return;
    if (!validSample(result)) throw new Error("服务器返回的请求采样未通过校验");
    sample.value = result;
    error.value = "";
  } catch (cause) {
    if (request === current) {
      supported = !(cause instanceof PanelResponseError && cause.status === 404);
      error.value = supported ? (cause as Error).message : "实时请求采样需要新版面板。";
    }
  } finally {
    if (request === current) {
      request = undefined;
      if (supported && props.active) timer = setTimeout(refresh, 5000);
    }
  }
}
watch([() => props.active, () => props.actor], () => {
  stop();
  sample.value = undefined;
  error.value = "";
  void refresh();
}, { immediate: true, flush: "sync" });
onUnmounted(stop);
</script>

<template>
  <section class="waf-traffic" aria-labelledby="waf-traffic-title">
    <header>
      <div>
        <h4 id="waf-traffic-title">实时请求</h4>
        <p>受管 Nginx 站点 · 最近 10 秒平均</p>
      </div>
      <strong :aria-label="qps === undefined ? '请求速率未核对' : qps + ' 次每秒'">{{ qps === undefined ? "—" : (sample?.partial ? "≥ " : "") + qps }} <small>次/秒</small></strong>
    </header>
    <div v-if="chart.length" class="waf-traffic-chart" aria-label="最近 20 个完整秒的请求数">
      <div v-for="bin in chart" :key="bin.at" :title="formatPanelDateTime(bin.at) + ' · ' + bin.requests + ' 次'">
        <span :style="{ height: bin.height + '%' }"></span>
      </div>
    </div>
    <p v-if="error" role="status">{{ error }}{{ sample ? "，保留上次采样。" : "" }}</p>
    <p v-if="sample">采样截至 {{ formatPanelDateTime(sample.end) }} · 读取 {{ sample.read }} / {{ sample.sites }} 个站点日志
      <span v-if="sample.partial"> · 采样窗口未完整覆盖，计数为下界</span>
    </p>
  </section>
</template>

<style scoped>
.waf-traffic {
  margin: 12px 0;
  padding: 12px 14px;
  min-width: 0;
  border: 1px solid var(--el-border-color-light);
  border-radius: 8px;
}
.waf-traffic header { display: flex; justify-content: space-between; align-items: center; gap: 12px; }
.waf-traffic h4, .waf-traffic p { margin: 0; }
.waf-traffic p { font-size: 12px; color: var(--el-text-color-secondary); }
.waf-traffic strong { font-size: 25px; font-variant-numeric: tabular-nums; color: var(--el-color-primary); white-space: nowrap; }
.waf-traffic small { font-size: 12px; color: var(--el-text-color-regular); }
.waf-traffic-chart { height: 67px; display: grid; grid-template-columns: repeat(20, minmax(0, 1fr)); gap: 4px; align-items: stretch; margin: 10px 0; border-bottom: 1px solid var(--el-border-color); }
.waf-traffic-chart div { display: flex; align-items: flex-end; }
.waf-traffic-chart span { display: block; width: 100%; border-radius: 3px 3px 0 0; background: var(--el-color-primary); }
</style>
