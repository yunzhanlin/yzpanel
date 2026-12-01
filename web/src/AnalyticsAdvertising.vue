<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { browserAnalyticsQueryParams, browserAnalyticsReportMatches, type BrowserAnalyticsQuery } from "./browserAnalyticsQuery";

type API = <T>(path: string) => Promise<T>;
type Row = { name: string; sessions: number; visitors: number; pageviews: number };
type Dimension = { rows: Row[]; total: number; partial: boolean };
type Report = {
  site_id: string; from: string; to: string;
  filter: { source_kind: string; source: string; landing: string };
  dimensions: Record<string, Dimension>;
  sessions: number; visitors: number; pageviews: number; legacy_sessions: number;
  unattributed_sessions: number; partial: boolean;
};
const props = defineProps<{ api: API; query: BrowserAnalyticsQuery }>();
const groups = [
  ["campaign", "活动"], ["source", "UTM 来源"], ["medium", "媒介"],
  ["content", "内容"], ["term", "关键词"], ["referrer", "入口来源域名"], ["landing", "落地页"],
] as const;
const group = ref("campaign");
const sourceKind = ref("referrer");
const source = ref("");
const landing = ref("");
const search = ref("");
const busy = ref(false);
const error = ref("");
const report = ref<Report>();
const applied = ref("");
const requestKey = computed(() => JSON.stringify([props.query.key, sourceKind.value, source.value.trim(), landing.value.trim()]));
const current = computed(() => applied.value === requestKey.value ? report.value : undefined);
const dimension = computed(() => current.value?.dimensions[group.value]);
const rows = computed(() => {
  const match = search.value.trim().toLocaleLowerCase();
  return (dimension.value?.rows ?? []).filter(row => row.name.toLocaleLowerCase().includes(match));
});
const page = ref(1);
const size = ref(20);
const visible = computed(() => rows.value.slice((page.value - 1) * size.value, page.value * size.value));
watch([group, search, size, current], () => { page.value = 1; });
let sequence = 0;

async function load() {
  if (busy.value || props.query.problem) return;
  const query = props.query;
  const ticket = ++sequence;
  const key = requestKey.value;
  const params = browserAnalyticsQueryParams(query);
  params.set("source_kind", sourceKind.value);
  if (source.value.trim()) params.set("source", source.value.trim());
  const path = landing.value.trim().split(/[?#]/, 1)[0];
  if (path) params.set("landing", path);
  busy.value = true;
  error.value = "";
  report.value = undefined;
  try {
    const result = await props.api<Report>(`/analytics/sites/${query.site}/advertising?${params}`);
    if (ticket !== sequence || key !== requestKey.value) return;
    if (result.site_id !== query.site || !browserAnalyticsReportMatches(query, result)) {
      throw new Error("返回的站点或日期与查询不符");
    }
    report.value = result;
    applied.value = key;
  } catch (cause) {
    if (ticket === sequence && key === requestKey.value) error.value = (cause as Error).message;
  } finally {
    if (ticket === sequence) busy.value = false;
  }
}

function exportReport() {
  if (!current.value) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(current.value, null, 2)], {type: "application/json"}));
  const link = document.createElement("a");
  link.href = url;
  link.download = `website-advertising-${props.query.site}.json`;
  link.click();
  URL.revokeObjectURL(url);
}
onMounted(load);
onBeforeUnmount(() => { ++sequence; });
</script>

<template>
  <section class="advertising-workspace" aria-label="广告追踪报表">
    <form class="advertising-filters" @submit.prevent="load">
      <label>来源类型
        <select v-model="sourceKind" :disabled="busy">
          <option value="referrer">来源域名</option>
          <option value="utm">UTM 来源</option>
        </select>
      </label>
      <label>来源
        <input v-model="source" maxlength="253" :disabled="busy" :placeholder="sourceKind === 'referrer' ? '例如 search.example.com' : '例如 newsletter'" />
      </label>
      <label>落地页
        <input v-model="landing" maxlength="2048" :disabled="busy" placeholder="/landing 或本站 URL" />
      </label>
      <el-button native-type="submit" type="primary" :disabled="busy">{{busy ? '查询中' : '查询广告数据'}}</el-button>
      <el-button :disabled="!current || busy" @click="exportReport">导出广告报表</el-button>
    </form>
    <p>报表按会话的第一个页面归因，并统计该会话在所选时间范围内的去重浏览。落地页按路径匹配，忽略查询与片段。</p>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <template v-if="current && dimension">
      <p>统计范围（UTC）{{current.from}} → {{current.to}}</p>
      <el-descriptions :column="1" border class="ad-totals">
        <el-descriptions-item label="匹配的会话 / 访客 / 浏览">{{current.sessions}} / {{current.visitors}} / {{current.pageviews}}</el-descriptions-item>
        <el-descriptions-item label="匹配的旧采集会话">{{current.legacy_sessions}}</el-descriptions-item>
        <el-descriptions-item label="时段内入口无法确认的会话">{{current.unattributed_sessions}}</el-descriptions-item>
      </el-descriptions>
      <div class="advertising-filters">
        <label>统计维度 <select v-model="group"><option v-for="[key, label] of groups" :key="key" :value="key">{{label}}</option></select></label>
        <label>在当前结果搜索 <input v-model="search" maxlength="128" /></label>
      </div>
      <el-alert v-if="dimension.partial" type="warning" title="当前结果受采样或明细上限限制，可缩短时间范围后重新查询。" :closable="false" />
      <el-table :data="visible" empty-text="无匹配数据" aria-label="广告追踪明细">
        <el-table-column prop="name" label="项目" />
        <el-table-column prop="sessions" label="会话" align="right" width="92" />
        <el-table-column prop="visitors" label="浏览器访客" align="right" width="108" />
        <el-table-column prop="pageviews" label="去重浏览" align="right" width="100" />
      </el-table>
      <el-pagination v-if="rows.length" v-model:current-page="page" v-model:page-size="size" :page-sizes="[10,20,50,100]" :total="rows.length" layout="total, sizes, prev, pager, next" />
    </template>
  </section>
</template>

<style scoped>
.advertising-filters { display: flex; align-items: end; flex-wrap: wrap; gap: .6rem; }
.advertising-filters label { display: grid; gap: .25rem; flex: 1 0 10rem; }
.advertising-filters input, .advertising-filters select { width: 100%; min-width: 0; height: 32px; box-sizing: border-box; padding: 0 .5rem; border: 1px solid var(--el-border-color); border-radius: 4px; background: var(--el-bg-color); color: inherit; font: inherit; }
.advertising-filters .el-button { margin-left: 0; }
.ad-totals { margin: .75rem 0; }
</style>
