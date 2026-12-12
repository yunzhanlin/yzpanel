<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import AppModuleReport from "./AppModuleReport.vue";
import { formatPanelDateTime } from "./panelTime";
import { renderSiteDiagnosisHTML, siteDiagnosisRetryTarget } from "./siteDiagnosisReport";

type Site = { id: string; name: string; domain: string };
type Row = { id: string; site_id: string; domain: string; path: string; checked_at: string; bytes: number };
type Archive = { reports: Row[]; sites: { id: string; domain: string }[]; more: boolean; offset: number };
type Detail = Row & { report: Record<string, unknown>; sha256: string };
const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  active: boolean;
  sites: Site[];
}>();

const emit = defineEmits<{ diagnose: [target: { site_id: string; domain: string; path: string }] }>();

const route = "/app-modules/site-diagnosis/diagnosis-history";
const siteId = ref("");
const page = ref<Archive>();
const detail = ref<Detail>();
const retryTarget = computed(() => detail.value && siteDiagnosisRetryTarget(detail.value, props.sites));
const pending = ref(false);
const error = ref("");
const notice = ref("");
let epoch = 0;

function message(cause: unknown) {
  return cause instanceof Error ? cause.message : String(cause);
}

async function load(offset = 0) {
  if (!props.active || pending.value) return;
  const scope = ++epoch;
  pending.value = true;
  error.value = "";
  detail.value = undefined;
  try {
    const query = new URLSearchParams({offset: String(offset)});
    if (siteId.value) query.set("site_id", siteId.value);
    const result = await props.api<Archive>(`${route}?${query}`);
    if (scope === epoch) page.value = result;
  } catch (cause) {
    if (scope === epoch) {
      page.value = undefined;
      error.value = message(cause);
    }
  } finally {
    if (scope === epoch) pending.value = false;
  }
}

async function open(row: Row) {
  if (!props.active || pending.value) return;
  const scope = ++epoch;
  pending.value = true;
  error.value = "";
  notice.value = "";
  detail.value = undefined;
  try {
    const result = await props.api<Detail>(`${route}/${row.id}`);
    if (result.id !== row.id || result.site_id !== row.site_id || result.domain !== row.domain ||
        result.path !== row.path || result.checked_at !== row.checked_at || result.bytes !== row.bytes ||
        !/^[0-9a-f]{64}$/.test(result.sha256)) {
      throw Error("历史报告身份无法核对");
    }
    if (scope === epoch) detail.value = result;
  } catch (cause) {
    if (scope === epoch) error.value = message(cause);
  } finally {
    if (scope === epoch) pending.value = false;
  }
}

function download(extension: "json" | "html") {
  if (!detail.value || pending.value) return;
  const {id, report} = detail.value;
  const html = extension === "html";
  const content = html ? renderSiteDiagnosisHTML(report) : JSON.stringify(report, null, 2) + "\n";
  const url = URL.createObjectURL(new Blob([content], {type: html ? "text/html;charset=utf-8" : "application/json"}));
  const link = document.createElement("a");
  link.href = url;
  link.download = `site-diagnosis-${id}.${extension}`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function remove() {
  if (!props.active || !detail.value || pending.value) return;
  const {id, sha256} = detail.value;
  const scope = ++epoch;
  pending.value = true;
  error.value = "";
  notice.value = "";
  try {
    const result = await props.api<{deleted: boolean}>(`${route}/${id}`, "DELETE", {sha256});
    if (result.deleted !== true) throw Error("未取得删除回执");
    if (scope !== epoch) return;
    detail.value = undefined;
    notice.value = "已移除所选历史报告";
  } catch (cause) {
    if (scope === epoch) error.value = message(cause);
    return;
  } finally {
    if (scope === epoch) pending.value = false;
  }
  if (scope === epoch) await load();
}

watch(() => props.active, active => {
  epoch++;
  page.value = undefined;
  detail.value = undefined;
  error.value = "";
  notice.value = "";
  pending.value = false;
  if (active) void load();
}, {immediate: true, flush: "sync"});
onBeforeUnmount(() => { epoch++; });
</script>

<template>
  <section class="history" aria-label="网站诊断历史">
    <div class="controls">
      <label>网站
        <select v-model="siteId" :disabled="pending" @change="load()">
          <option value="">全部网站</option>
          <option v-for="site in page?.sites" :key="site.id" :value="site.id">{{site.domain}}</option>
        </select>
      </label>
      <el-button :disabled="pending" @click="load(page?.offset ?? 0)">刷新</el-button>
      <el-button :disabled="pending || !page?.offset" @click="load(Math.max(0, (page?.offset ?? 0) - 25))">上一页</el-button>
      <el-button :disabled="pending || !page?.more" @click="load((page?.offset ?? 0) + 25)">下一页</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <p v-if="notice" role="status">{{notice}}</p>
    <p v-else-if="pending" role="status">正在读取报告…</p>
    <p v-else-if="page && !page.reports.length">此范围暂无历史报告。</p>
    <ul v-if="page?.reports.length">
      <li v-for="row in page.reports" :key="row.id">
        <div><strong>{{row.domain}}{{row.path}}</strong><p>{{formatPanelDateTime(row.checked_at)}} · {{row.bytes}} B</p></div>
        <el-button :disabled="pending" :aria-label="`打开 ${row.domain} ${formatPanelDateTime(row.checked_at)} 的诊断报告`" @click="open(row)">打开报告</el-button>
      </li>
    </ul>
    <section v-if="detail" aria-label="历史诊断报告">
      <h4>{{detail.domain}}{{detail.path}}</h4>
      <AppModuleReport id="site-diagnosis" :report="detail.report" :sites="sites" />
      <div class="controls">
        <el-button v-if="retryTarget" :disabled="pending" type="primary" plain @click="emit('diagnose', retryTarget)">再次诊断</el-button>
        <el-button :disabled="pending" @click="download('html')">导出 HTML</el-button>
        <el-button :disabled="pending" @click="download('json')">导出 JSON</el-button>
        <el-popconfirm title="删除这份历史报告？" confirm-button-text="删除报告" cancel-button-text="取消" @confirm="remove">
          <template #reference><el-button type="danger" plain :disabled="pending">删除这份报告</el-button></template>
        </el-popconfirm>
      </div>
    </section>
  </section>
</template>

<style scoped>
.history { display: grid; gap: 12px; min-width: 0; overflow-wrap: anywhere; }
.controls, li { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.controls :deep(.el-button + .el-button) { margin-left: 0; }
.controls select { min-height: 32px; padding: 0 8px; color: var(--el-text-color-primary); border: 1px solid var(--el-border-color); border-radius: 6px; background: var(--el-fill-color-blank); }
ul { list-style: none; padding: 0; margin: 0; }
li { padding: 9px 0; border-bottom: 1px solid var(--el-border-color); justify-content: space-between; }
p, h4 { margin: 0; }
li p { color: var(--muted); font-size: 12px; }
</style>
