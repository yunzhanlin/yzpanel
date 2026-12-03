<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";
import { browserAnalyticsQueryFence, browserAnalyticsQueryParams, browserAnalyticsReportMatches } from "./browserAnalyticsQuery";
import type { BrowserAnalyticsQuery } from "./browserAnalyticsQuery";
import { randomId } from "./randomId";

interface Definition {
  id: string;
  name: string;
  steps: string[];
  window_seconds: number;
  revision: number;
}

interface SavedReport {
  site_id: string;
  definition: Definition;
  report: {
    from: string;
    to: string;
    completed_sessions: number;
    sampled_pageviews: number;
    unique_pageviews: number;
    ordering_uncertain_sessions: number;
    partial: boolean;
    duration_seconds: Record<string, number> | null;
    steps: { path: string; sessions: number; overall_rate: number; previous_rate: number; drop_off: number }[];
    limitations: string[];
  };
}

const props = defineProps<{
  query: BrowserAnalyticsQuery;
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
}>();
const base = computed(() => `/analytics/sites/${props.query.site}/funnels`);
const items = ref<Definition[]>([]);
const active = ref("");
const selected = computed(() => items.value.find(item => item.id === active.value));
const draft = ref<{id: string; revision: number; name: string; paths: string; seconds: number}>();
const busy = ref(false);
const reporting = ref(false);
const error = ref("");
const reportError = ref("");
const result = ref<SavedReport>();
const reportKey = computed(() => JSON.stringify([props.query.key, active.value, selected.value?.revision]));
const fence = browserAnalyticsQueryFence();
let disposed = false;

async function reload(preferred = active.value) {
  const values = await props.api<Definition[]>(base.value);
  if (disposed) return;
  items.value = values;
  active.value = values.some(item => item.id === preferred) ? preferred : values[0]?.id ?? "";
}

async function change(task: () => Promise<void>) {
  if (busy.value || disposed) return;
  busy.value = true;
  error.value = "";
  try {
    await task();
  } catch (cause) {
    if (!disposed) error.value = (cause as Error).message;
  } finally {
    busy.value = false;
  }
}

function edit(item?: Definition) {
  error.value = "";
  draft.value = {
    id: item?.id ?? randomId().replaceAll("-", ""),
    revision: item?.revision ?? 0,
    name: item?.name ?? "",
    paths: item?.steps.join("\n") ?? "",
    seconds: item?.window_seconds ?? 300,
  };
}

async function refresh() {
  await change(async () => {
    await reload();
    draft.value = undefined;
  });
}

async function save() {
  const form = draft.value;
  if (!form) return;
  const steps = form.paths.split(/\r?\n/).map(path => path.trim()).filter(Boolean);
  const name = form.name.trim();
  if (!name || new TextEncoder().encode(name).length > 128 || steps.length < 2 || steps.length > 8 ||
      !Number.isInteger(form.seconds) || form.seconds < 1 || form.seconds > 86400) {
    error.value = "请填写名称（最多 128 字节）、2–8 个页面路径和 1–86400 秒的转化时限。";
    return;
  }
  await change(async () => {
    const saved = await props.api<Definition>(`${base.value}/${form.id}`, "PUT", {
      name, steps, window_seconds: form.seconds, revision: form.revision,
    });
    if (disposed) return;
    if (saved.id !== form.id || saved.revision !== form.revision + 1)
      throw new Error("无法核对保存结果，请刷新列表确认。");
    items.value = [...items.value.filter(item => item.id !== saved.id), saved].sort((a, b) => a.name.localeCompare(b.name, "zh-CN"));
    active.value = saved.id;
    draft.value = undefined;
  });
}

async function remove() {
  const item = selected.value;
  if (!item || busy.value) return;
  try {
    await ElMessageBox.confirm(`删除「${item.name}」的漏斗定义？已采集的访问记录仍可用于其他报表。`, "删除漏斗", {
      confirmButtonText: "删除", cancelButtonText: "取消", type: "warning",
    });
  } catch {
    return;
  }
  await change(async () => {
    const receipt = await props.api<{id: string; deleted: boolean}>(`${base.value}/${item.id}?revision=${item.revision}`, "DELETE");
    if (disposed) return;
    if (receipt.id !== item.id || receipt.deleted !== true)
      throw new Error("无法核对删除结果，请刷新列表确认。");
    items.value = items.value.filter(value => value.id !== item.id);
    if (active.value === item.id) active.value = items.value[0]?.id ?? "";
  });
}

async function generate() {
  const item = selected.value;
  const query = props.query;
  if (!item || query.problem || reporting.value) return;
  const ticket = fence.capture(reportKey.value);
  reporting.value = true;
  result.value = undefined;
  reportError.value = "";
  try {
    const params = browserAnalyticsQueryParams(query);
    const response = await props.api<SavedReport>(`${base.value}/${item.id}/report?${params}`);
    if (!fence.current(ticket, reportKey.value)) return;
    const {definition, report} = response;
    if (response.site_id !== query.site || definition?.id !== item.id || definition.revision !== item.revision ||
        definition.name !== item.name || definition.window_seconds !== item.window_seconds ||
        !Array.isArray(report?.steps) || report.steps.length !== item.steps.length ||
        report.steps.some((step, index) => step.path !== item.steps[index]) ||
        !browserAnalyticsReportMatches(query, report))
      throw new Error("报表与当前网站、漏斗或时间范围不一致，请刷新列表后查询。");
    result.value = response;
  } catch (cause) {
    if (fence.current(ticket, reportKey.value)) reportError.value = (cause as Error).message;
  } finally {
    if (fence.current(ticket, reportKey.value)) reporting.value = false;
  }
}

function exportReport() {
  const value = result.value;
  if (!value) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], {type: "application/json"}));
  const link = document.createElement("a");
  link.href = url;
  link.download = `website-funnel-${value.definition.id}.json`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

watch(reportKey, () => {
  fence.invalidate();
  result.value = undefined;
  reportError.value = "";
  reporting.value = false;
}, {flush: "sync"});
onMounted(() => change(() => reload()));
onBeforeUnmount(() => {
  disposed = true;
  fence.invalidate();
});
</script>

<template>
  <section class="saved-funnels">
    <div class="funnel-controls">
      <el-select v-model="active" aria-label="已保存漏斗" placeholder="选择已保存漏斗" :disabled="busy || !!draft">
        <el-option v-for="item in items" :key="item.id" :value="item.id" :label="item.name" />
      </el-select>
      <el-button :disabled="busy" @click="refresh">刷新列表</el-button>
      <el-button type="primary" :disabled="busy || !!draft || items.length >= 50" @click="edit()">新建漏斗</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <el-form v-if="draft" label-position="top" @submit.prevent="save">
      <el-form-item label="漏斗名称">
        <el-input v-model="draft.name" aria-label="漏斗名称" maxlength="128" :disabled="busy" />
      </el-form-item>
      <el-form-item label="页面路径（2–8 步，每行一步，按访问顺序）">
        <el-input v-model="draft.paths" type="textarea" :rows="4" maxlength="16400" aria-label="保存漏斗页面路径" :disabled="busy" />
      </el-form-item>
      <el-form-item label="从第一步到最后一步的最长时间（秒）">
        <el-input-number v-model="draft.seconds" :min="1" :max="86400" :precision="0" aria-label="漏斗时限（秒）" :disabled="busy" />
      </el-form-item>
      <el-button type="primary" native-type="submit" :loading="busy">保存漏斗</el-button>
      <el-button :disabled="busy" @click="draft = undefined; error = ''">取消编辑</el-button>
    </el-form>
    <template v-else-if="selected">
      <ol class="funnel-paths">
        <li v-for="(path, index) in selected.steps" :key="index"><code>{{ path }}</code></li>
      </ol>
      <p>转化时限 {{ selected.window_seconds }} 秒</p>
      <div class="funnel-controls">
        <el-button type="primary" :loading="reporting" :disabled="busy || !!query.problem" @click="generate">查看漏斗报表</el-button>
        <el-button :disabled="!result" @click="exportReport">导出漏斗报表</el-button>
        <el-button :disabled="busy" @click="edit(selected)">编辑漏斗</el-button>
        <el-button type="danger" plain :disabled="busy" @click="remove">删除漏斗</el-button>
      </div>
    </template>
    <el-empty v-else-if="!busy && !error" description="此网站尚未保存转化漏斗" />
    <el-alert v-if="query.problem && selected && !draft" :title="query.problem" type="warning" :closable="false" />
    <el-alert v-if="reportError" :title="reportError" type="error" :closable="false" />
    <template v-if="result && !draft">
      <el-alert v-if="result.report.partial" title="达到查询上限，部分早期事件未计入。请缩短时间范围。" type="warning" :closable="false" />
      <el-alert v-if="result.report.ordering_uncertain_sessions" title="部分会话的访问顺序无法确认，转化结果为估计值。" type="warning" :closable="false" />
      <p>{{ result.report.from }} 至 {{ result.report.to }} · {{ result.report.unique_pageviews }} 次去重页面访问 · {{ result.report.completed_sessions }} 个完成会话</p>
      <el-table :data="result.report.steps">
        <el-table-column type="index" label="步骤" width="65" />
        <el-table-column prop="path" label="页面路径" show-overflow-tooltip />
        <el-table-column prop="sessions" label="到达会话" width="100" />
        <el-table-column label="入口转化率" width="110"><template #default="{row}">{{ row.overall_rate.toFixed(1) }}%</template></el-table-column>
        <el-table-column label="上步转化率" width="110"><template #default="{row, $index}">{{ $index ? row.previous_rate.toFixed(1) + '%' : '—' }}</template></el-table-column>
        <el-table-column label="到下步流失" width="110"><template #default="{row, $index}">{{ $index === result.report.steps.length - 1 ? '—' : row.drop_off }}</template></el-table-column>
      </el-table>
      <p v-if="result.report.duration_seconds">
        完成耗时（秒）
        <span v-for="(value, key) in result.report.duration_seconds" :key="key" class="funnel-duration">{{ String(key).toUpperCase() }} {{ value.toFixed(1) }}</span>
      </p>
    </template>
  </section>
</template>

<style scoped>
.saved-funnels {
  display: grid;
  gap: 12px;
}
.funnel-controls {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.funnel-controls .el-select {
  width: min(100%, 300px);
}
.funnel-controls .el-button + .el-button {
  margin-left: 0;
}
.funnel-paths {
  margin: 0;
  padding-inline-start: 26px;
  overflow-wrap: anywhere;
}
.saved-funnels p {
  margin: 0;
}
.funnel-duration {
  margin-inline-start: 12px;
}
</style>
