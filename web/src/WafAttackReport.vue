<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";
import { wafDraft, wafReportScope, wafReportSearch, wafReportShortcuts, type WAFDraft, type WAFRange } from "./wafReportScope";
import type { WafSiteChoice } from "./wafSites";

type API = <T>(path: string, method?: string, body?: unknown, key?: string, signal?: AbortSignal) => Promise<T>;
type Dimension = "ip" | "path";
interface BlockEvent {
  time: string;
  site: string;
  ip: string;
  path?: string;
  path_truncated?: boolean;
  reason: string;
  action: string;
  status: number;
}
interface Report {
  total: number;
  scanned: number;
  partial: boolean;
  events: BlockEvent[];
}
const props = defineProps<{
  api: API;
  active: boolean;
  installed: boolean;
  actor?: string;
  sites: WafSiteChoice[];
  reasonName: (reason: string) => string;
  canPrepareDeny: boolean;
}>();
const emit = defineEmits<{ prepareDeny: [ip: string, site: string] }>();
const site = ref("");
const range = ref<[Date, Date]>();
const dimension = ref<Dimension>("ip");
const chosen = ref("");
const detailPage = ref(1);
const detailsPerPage = 20;
const busy = ref(false);
const error = ref("");
const report = ref<{ data: Report; draft: WAFDraft; window: WAFRange }>();
let request: AbortController | undefined;

const draft = () => wafDraft({ site_id: site.value, ip: "", rule: "", action: "block" }, range.value);
const outdated = computed(() => {
  if (!report.value) return false;
  try { return JSON.stringify(report.value.draft) !== JSON.stringify(draft()); }
  catch { return true; }
});
function identity(event: BlockEvent, field: Dimension) {
  if (field === "ip") return event.ip;
  return !event.path_truncated && event.path?.startsWith("/") ? event.path : undefined;
}
const ranking = computed(() => {
  const counts = new Map<string, number>();
  for (const event of report.value?.data.events || []) {
    const name = identity(event, dimension.value);
    if (name) counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  return [...counts].map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)).slice(0, 20);
});
const matches = computed(() => chosen.value ? (report.value?.data.events || [])
  .filter(event => identity(event, dimension.value) === chosen.value) : []);
const missingPaths = computed(() => (report.value?.data.events || [])
  .filter(event => !identity(event, "path")).length);
const detailRows = computed(() => matches.value.slice((detailPage.value - 1) * detailsPerPage, detailPage.value * detailsPerPage));
const siteLabel = computed(() => {
  const id = report.value?.draft.site_id;
  return id ? props.sites.find(item => item.id === id)?.domain || "原查询站点" : "所有站点";
});
watch(dimension, resetDetails);
function resetDetails() { chosen.value = ""; detailPage.value = 1; }
function showDetails(name: string) { chosen.value = name; detailPage.value = 1; }
function cancelRead() {
  request?.abort();
  request = undefined;
  busy.value = false;
}
async function query() {
  if (!props.active || !props.installed || !props.actor || busy.value) return;
  error.value = "";
  resetDetails();
  const active = new AbortController();
  request = active;
  busy.value = true;
  try {
    const filters = draft();
    // Match the existing export ceiling so rankings and drill-down use the
    // same bounded, authenticated event snapshot instead of one visible page.
    const limit = 5000;
    const path = "/software/nginx-waf/report?" + wafReportSearch(filters, 1, limit);
    const result = await props.api<Report>(path, "GET", undefined, undefined, active.signal);
    if (request !== active || active.signal.aborted) return;
    const window = wafReportScope(result, filters, 1, limit);
    if (!window || result.events.some(event => !event || event.action !== "block" ||
      typeof event.ip !== "string" || typeof event.time !== "string" ||
      (event.path !== undefined && typeof event.path !== "string"))) {
      throw new Error("报表响应与本次查询范围不符。");
    }
    report.value = { data: result, draft: filters, window };
  } catch (cause) {
    if (request === active && !active.signal.aborted) error.value = (cause as Error).message;
  } finally {
    if (request === active) cancelRead();
  }
}
watch(() => props.actor, () => {
  cancelRead();
  report.value = undefined;
  error.value = "";
  site.value = "";
  range.value = undefined;
  resetDetails();
  void query();
}, { flush: "sync" });
watch([() => props.active, () => props.installed], ([active, installed]) => {
  if (!active || !installed) cancelRead();
  if (!installed) { report.value = undefined; resetDetails(); }
  if (active && installed && !report.value) void query();
}, { immediate: true });
onUnmounted(cancelRead);
</script>

<template>
  <section class="attack-report" aria-label="拦截报表">
    <div class="attack-report-filters">
      <el-select v-model="site" filterable placeholder="所有站点" aria-label="报表网站">
        <el-option value="" label="所有站点" />
        <el-option v-for="item in sites" :key="item.id" :value="item.id" :label="item.domain" />
      </el-select>
      <el-date-picker v-model="range" type="datetimerange" :shortcuts="wafReportShortcuts" start-placeholder="开始时间" end-placeholder="结束时间" />
      <el-button :loading="busy" :disabled="!installed" @click="query">查询报表</el-button>
    </div>
    <p v-if="report" class="attack-report-scope">
      {{ siteLabel }} · {{ formatPanelDateTime(report.window.from) }} 至 {{ formatPanelDateTime(report.window.to) }} · 已核对 {{ report.data.total }} 条拦截
    </p>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <p v-if="outdated" role="status">筛选已更改，当前展示上次查询结果。</p>
    <p v-if="report?.data.partial" role="status">统计覆盖最近的有界日志快照，更早的事件未计入。</p>
    <el-radio-group v-model="dimension" size="small" aria-label="排名维度">
      <el-radio-button value="ip">来源 IP</el-radio-button>
      <el-radio-button value="path">请求路径</el-radio-button>
    </el-radio-group>
    <p v-if="dimension === 'path' && missingPaths">{{ missingPaths }} 条事件缺少完整路径，未计入路径排名。</p>
    <el-table :data="ranking" v-loading="busy" :empty-text="report ? '本范围内暂无可统计的拦截' : '尚未取得报表'" max-height="350">
      <el-table-column prop="name" :label="dimension === 'ip' ? '生效客户端 IP' : '请求路径'" min-width="200" show-overflow-tooltip />
      <el-table-column prop="count" label="拦截次数" width="110" />
      <el-table-column label="操作" :width="dimension === 'ip' && report?.draft.site_id ? 188 : 105">
        <template #default="{row}">
          <el-button link type="primary" :disabled="outdated || busy" @click="showDetails(row.name)">查看明细</el-button>
          <el-button v-if="dimension === 'ip' && report?.draft.site_id" link type="primary"
            :disabled="outdated || busy || !canPrepareDeny" @click="emit('prepareDeny', row.name, report.draft.site_id)">填入黑名单</el-button>
        </template>
      </el-table-column>
    </el-table>
    <section v-if="chosen && !outdated" class="attack-report-detail" aria-label="拦截明细">
      <h4>{{ chosen }} · {{ matches.length }} 条</h4>
      <el-table :data="detailRows" max-height="350">
        <el-table-column label="时间" width="165"><template #default="{row}">{{ formatPanelDateTime(row.time) }}</template></el-table-column>
        <el-table-column prop="site" label="网站" min-width="125" show-overflow-tooltip />
        <el-table-column prop="ip" label="来源 IP" min-width="130" />
        <el-table-column prop="path" label="请求路径" min-width="180" show-overflow-tooltip />
        <el-table-column label="命中规则" min-width="110"><template #default="{row}">{{ reasonName(row.reason) }}</template></el-table-column>
        <el-table-column prop="status" label="状态码" width="80" />
      </el-table>
      <el-pagination v-if="matches.length > detailsPerPage" v-model:current-page="detailPage"
        :page-size="detailsPerPage" :total="matches.length" layout="total, prev, pager, next" />
    </section>
  </section>
</template>

<style scoped>
.attack-report { display: grid; gap: 10px; }
.attack-report-filters {
  display: grid;
  grid-template-columns: minmax(160px, 220px) minmax(300px, 375px) max-content;
  align-items: center;
  gap: 8px;
}
.attack-report-filters > :deep(.el-date-editor) { width: 100%; min-width: 0; }
@media (max-width: 720px) {
  .attack-report-filters { grid-template-columns: minmax(0, 1fr); }
  .attack-report-filters > .el-button { justify-self: start; }
}
.attack-report p { margin: 0; color: var(--el-text-color-secondary); }
.attack-report-detail { margin-top: 12px; min-width: 0; }
.attack-report-detail h4 { margin: 0 0 8px; overflow-wrap: anywhere; }
.attack-report-detail .el-pagination { margin-top: 8px; }
</style>
