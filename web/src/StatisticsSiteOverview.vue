<script setup lang="ts">
import {airy} from './appearance'
import { computed, onScopeDispose, ref, watch } from "vue";
import SiteTrafficChart from "./SiteTrafficChart.vue";
import { formatPanelDateTime } from "./panelTime";
import { formatTrafficBytes, readSiteTrafficDays, type SiteTrafficSummary } from "./siteTrafficChart";

interface Site { id: string; name: string; domain: string }

const props = defineProps<{
  load: (signal: AbortSignal) => Promise<SiteTrafficSummary>;
  sites: Site[];
  active: boolean;
}>();
const emit = defineEmits<{ (event: "site", id: string): void }>();
const summary = ref<SiteTrafficSummary>();
const error = ref("");
const loading = ref(false);
const search = ref("");
const bySite = computed(() => new Map(summary.value?.sites.map(row => [row.id, row])));
const rank=ref(airy.value?'bytes':'original')
const onlyMissing=ref(false)
const trafficStats=computed(()=>{
 const days=summary.value?.days||[]
 const today=days.at(-1),previous=days.at(-2)
 const change=today&&previous?.requests?((today.requests/previous.requests-1)*100).toFixed(1)+'%':'—'
 return [['今日请求',today?.requests.toLocaleString()??'—'],['今日流量',today?formatTrafficBytes(today.bytes,1):'—'],['较昨日全天请求',change],['日志缺失',props.sites.filter(s=>!bySite.value.get(s.id)?.log_available).length+' 站']]
})
const rows = computed(() => {
  const term = search.value.trim().toLocaleLowerCase();
  return props.sites
    .filter(site => !term || `${site.name} ${site.domain}`.toLocaleLowerCase().includes(term))
    .map(site => ({ ...site, traffic: bySite.value.get(site.id) }))
    .filter(row=>!onlyMissing.value||!row.traffic?.log_available)
    .sort((a,b)=>{
      if(rank.value==='original')return 0
      const score=(r:typeof a)=>r.traffic?.log_available?(rank.value==='bytes'?r.traffic.today_bytes:r.traffic.today_requests??-1):-1
      return score(b)-score(a)
    });
});
const hasTraffic = computed(() => summary.value?.days.some(day => day.requests > 0)
  || summary.value?.sites.some(site => site.log_available));
let operation: AbortController | undefined;

async function refresh() {
  if (!props.active || loading.value || !props.sites.length) return;
  const request = new AbortController();
  operation = request;
  loading.value = true;
  try {
    const result = await props.load(request.signal);
    if (request.signal.aborted) return;
    if (!Array.isArray(result.sites) || result.sites.length > 200 || typeof result.partial !== "boolean" ||
        !Number.isFinite(Date.parse(result.updated_at)) || result.sites.some(row =>
          !row || !/^[a-f0-9]{32}$/.test(row.id) || !Number.isSafeInteger(row.today_bytes) || row.today_bytes < 0 ||
          row.today_requests !== undefined && (!Number.isSafeInteger(row.today_requests) || row.today_requests < 0) ||
          row.log_available !== undefined && typeof row.log_available !== "boolean"
        ) || new Set(result.sites.map(row => row.id)).size !== result.sites.length) throw new Error("Invalid traffic summary");
    const days = readSiteTrafficDays(result.days);
    if (days.length !== 7) throw new Error("Invalid traffic window");
    summary.value = { ...result, days };
    error.value = "";
  } catch {
    if (!request.signal.aborted) error.value = "访问日志暂时无法读取，请刷新重试。";
  } finally {
    if (operation === request) loading.value = false;
  }
}

function cancel() {
  operation?.abort();
  operation = undefined;
  loading.value = false;
}

watch(() => props.active, active => {
  if (active) void refresh();
  else cancel();
}, { immediate: true });
onScopeDispose(cancel);
</script>

<template>
  <section class="statistics-site-overview" aria-label="网站流量总览">
    <div class="statistics-site-toolbar">
      <div>
        <h3>近 7 日流量趋势</h3>
        <p>Nginx 访问日志 · UTC+8<span v-if="summary"> · {{ formatPanelDateTime(summary.updated_at) }} 更新</span></p>
      </div>
      <el-button :loading="loading" :disabled="!sites.length" @click="refresh">刷新数据</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="warning" :closable="false" />
    <div v-if="summary&&hasTraffic" :class="airy ? 'traffic-stats' : 'classic-traffic-stats'">
      <dl v-for="[label,value] in trafficStats" :key="label"><dt>{{label}}</dt><dd>{{value}}</dd></dl>
    </div>
    <SiteTrafficChart v-if="summary && hasTraffic" :days="summary.days" :partial="summary.partial"
      :stale-label="error ? formatPanelDateTime(summary.updated_at) : ''" />
    <p v-else-if="summary" role="status">当前没有可读取的 Nginx 访问日志。</p>
    <p v-else-if="!sites.length" role="status">当前没有可查看的网站。</p>
    <p v-else-if="loading" role="status">正在读取网站访问日志…</p>

    <div v-if="sites.length" class="statistics-site-toolbar statistics-site-table-heading">
      <h3>各站点今日流量</h3>
      <el-select v-model="rank" aria-label="流量排名方式" style="width:132px"><el-option label="默认顺序" value="original"/><el-option label="流量排行" value="bytes"/><el-option label="请求排行" value="requests"/></el-select>
      <el-checkbox v-model="onlyMissing" :disabled="!summary">仅看日志缺失</el-checkbox>
      <el-input v-model="search" clearable maxlength="128" aria-label="筛选统计站点" placeholder="搜索网站名称或域名" />
    </div>
    <el-table v-if="sites.length" :data="rows" row-key="id" empty-text="没有匹配的网站">
      <el-table-column label="网站" min-width="190">
        <template #default="{ row }">
          <strong>{{ row.name }}</strong><small v-if="row.name !== row.domain" class="statistics-site-domain">{{ row.domain }}</small>
        </template>
      </el-table-column>
      <el-table-column label="今日请求" min-width="100" align="right">
        <template #default="{ row }">{{ row.traffic?.log_available && Number.isSafeInteger(row.traffic.today_requests) ? row.traffic.today_requests.toLocaleString("zh-CN") : "—" }}</template>
      </el-table-column>
      <el-table-column label="今日流量" min-width="105" align="right">
        <template #default="{ row }">{{ row.traffic?.log_available ? formatTrafficBytes(row.traffic.today_bytes) : "—" }}</template>
      </el-table-column>
      <el-table-column label="操作" width="110" align="right">
        <template #default="{ row }"><el-button link type="primary" @click="emit('site', row.id)">请求明细</el-button></template>
      </el-table-column>
    </el-table>
  </section>
</template>

<style scoped>
.classic-traffic-stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(135px,1fr)); gap:12px; }
.classic-traffic-stats dl { margin:0; }
.classic-traffic-stats dt { color:var(--el-text-color-secondary); font-size:13px; }
.classic-traffic-stats dd { margin:4px 0 0; font-weight:600; font-variant-numeric:tabular-nums; }
.statistics-site-overview { display: grid; gap: 12px; }
.statistics-site-toolbar { display: flex; justify-content: space-between; align-items: center; gap: 8px 16px; flex-wrap: wrap; }
.statistics-site-toolbar h3 { margin: 0; }
.statistics-site-toolbar p { margin: 5px 0 0; color: var(--el-text-color-secondary); font-size: 13px; }
.statistics-site-table-heading { margin-top: 6px; }
.statistics-site-table-heading :deep(.el-input) { max-width: 250px; }
.statistics-site-domain { display: block; color: var(--el-text-color-secondary); overflow-wrap: anywhere; }
</style>
