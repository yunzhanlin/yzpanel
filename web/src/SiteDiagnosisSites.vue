<script setup lang="ts">
import { computed, onScopeDispose, ref, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";

interface Site { id: string; domain: string; name: string; php_version_id?: string }
interface LatestReport { id: string; domain: string; checked_at: string }

const props = defineProps<{
  sites: Site[];
  load: (signal: AbortSignal) => Promise<{ sites: LatestReport[] }>;
}>();
const emit = defineEmits<{ (event: "diagnose", ids: string[]): void }>();
const search = ref("");
const page = ref(1);
const selected = ref<string[]>([]);
const latest = ref<Map<string, LatestReport>>();
const loading = ref(false);
const error = ref(false);
const pageSize = 20;
const filtered = computed(() => {
  const term = search.value.trim().toLowerCase();
  return props.sites.filter(site => !term || `${site.name} ${site.domain}`.toLowerCase().includes(term));
});
const rows = computed(() => filtered.value.slice((page.value - 1) * pageSize, page.value * pageSize));
let request: AbortController | undefined;

watch(search, () => { page.value = 1; });
watch(() => props.sites, sites => {
  const allowed = new Set(sites.map(site => site.id));
  selected.value = selected.value.filter(id => allowed.has(id));
  page.value = Math.max(1, Math.min(page.value, Math.ceil(filtered.value.length / pageSize)));
});

function select(id: string, checked: boolean) {
  if (!checked) selected.value = selected.value.filter(previous => previous !== id);
  else if (selected.value.length < 4 && !selected.value.includes(id)) selected.value.push(id);
}
function reportDate(site: Site) {
  const row = latest.value?.get(site.id);
  if (row?.domain === site.domain) return formatPanelDateTime(row.checked_at);
  if (error.value) return "暂不可核对";
  return latest.value ? "暂无报告" : "读取中";
}
async function refresh() {
  if (loading.value) return;
  const controller = new AbortController();
  request = controller;
  loading.value = true;
  try {
    const result = await props.load(controller.signal);
    if (controller.signal.aborted) return;
    if (!Array.isArray(result.sites) || result.sites.length > 1000 || result.sites.some(report =>
      !report || !/^[a-f0-9]{32}$/.test(report.id) || typeof report.domain !== "string" ||
      !Number.isFinite(Date.parse(report.checked_at)))) throw new Error("Invalid diagnosis history");
    const records = new Map(result.sites.map(report => [report.id, report]));
    if (records.size !== result.sites.length) throw new Error("Duplicate sites");
    latest.value = records;
    error.value = false;
  } catch {
    if (!controller.signal.aborted) error.value = true;
  } finally {
    if (request === controller) loading.value = false;
  }
}

void refresh();
onScopeDispose(() => { request?.abort(); request = undefined; });
</script>

<template>
  <section class="diagnosis-site-list" aria-label="网站诊断站点列表">
    <div class="diagnosis-site-toolbar">
      <el-input v-model="search" aria-label="筛选诊断站点" placeholder="搜索网站或域名" maxlength="128" clearable />
      <el-button :loading="loading" @click="refresh">刷新最近报告</el-button>
      <el-button type="primary" :disabled="!selected.length" @click="emit('diagnose', [...selected])">
        {{ selected.length ? `诊断所选（${selected.length}/4）` : "诊断所选" }}
      </el-button>
    </div>
    <el-alert v-if="error" type="warning" :closable="false"
      :title="latest ? '最近报告刷新失败，已有时间为上次读取结果。' : '最近报告暂时无法读取。'" />
    <el-table :data="rows" row-key="id" :empty-text="search.trim() ? '没有匹配的网站' : '暂无可诊断的网站'">
      <el-table-column width="52" label="选择">
        <template #default="{ row }">
          <el-checkbox :model-value="selected.includes(row.id)" :aria-label="`选择网站 ${row.domain}`"
            :disabled="selected.length >= 4 && !selected.includes(row.id)" @change="select(row.id, $event === true)" />
        </template>
      </el-table-column>
      <el-table-column label="网站" min-width="165">
        <template #default="{ row }">
          <strong>{{ row.name }}</strong><small v-if="row.name !== row.domain" class="diagnosis-site-domain">{{ row.domain }}</small>
        </template>
      </el-table-column>
      <el-table-column label="PHP 绑定" min-width="105">
        <template #default="{ row }">{{ row.php_version_id ? row.php_version_id.replace(/^php-/, 'PHP ') : "静态" }}</template>
      </el-table-column>
      <el-table-column label="最近报告" min-width="150">
        <template #default="{ row }">{{ reportDate(row) }}</template>
      </el-table-column>
      <el-table-column label="操作" width="88" align="right">
        <template #default="{ row }"><el-button link type="primary" @click="emit('diagnose', [row.id])">诊断</el-button></template>
      </el-table-column>
    </el-table>
    <el-pagination v-if="filtered.length > pageSize" v-model:current-page="page" :page-size="pageSize"
      :total="filtered.length" layout="prev, pager, next" :pager-count="5" />
  </section>
</template>

<style scoped>
.diagnosis-site-list { display: grid; gap: 12px; }
.diagnosis-site-toolbar { display: flex; gap: 8px; flex-wrap: wrap; }
.diagnosis-site-toolbar :deep(.el-input) { max-width: 260px; }
.diagnosis-site-domain { display: block; color: var(--el-text-color-secondary); overflow-wrap: anywhere; }
</style>
