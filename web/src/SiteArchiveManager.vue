<script setup lang="ts">
import { ref, watch } from "vue";
import { Refresh, Search } from "@element-plus/icons-vue";
import { ElMessage } from "element-plus";
import { formatPanelDateTime } from "./panelTime";
import { randomId } from "./randomId";

interface Evidence {
  source: string;
  snapshot_sha256: string;
  job_id: string;
  original_enabled: boolean;
}
interface ArchivedSite {
	state?: string;
	restore_job_id?: string;
  id: string;
  name: string;
  domain: string;
  slug: string;
  php_version_id: string;
  domains: string[];
  archived_at: string;
  integrity: string;
  detail: string;
  evidence?: Evidence;
  restore_supported: boolean;
}
interface Inventory {
  items: ArchivedSite[];
  total: number;
  page: number;
  page_size: number;
  checked_at?: string;
  error?: string;
}
interface RestoreCheck { key: string; label: string; state: string; detail: string; }
interface RestorePreview {
  site: ArchivedSite;
  checks: RestoreCheck[];
  checked_at?: string;
  prerequisites_met: boolean;
  restore_supported: boolean;
  original_pool_active?: boolean;
  original_pool_enabled?: boolean;
}
const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown, idempotencyKey?: string) => Promise<T>;
}>();
const emit = defineEmits<{ job: [id: string]; changed: [] }>();
const visible = defineModel<boolean>({ default: false });
const loading = ref(false), query = ref(""), page = ref(1), pageSize = ref(20);
const items = ref<ArchivedSite[]>([]), total = ref(0), error = ref(""), checkedAt = ref("");
const selected = ref<ArchivedSite | null>(null), detailVisible = ref(false);
const previewVisible = ref(false), previewLoading = ref(false), previewError = ref("");
const preview = ref<RestorePreview | null>(null);
const confirmDomain = ref(""), submitting = ref(false);
let restoreKey = "";
let generation = 0;
let previewGeneration = 0;
function resetPreview() {
  ++previewGeneration;
  previewVisible.value = false;
  previewLoading.value = false;
  preview.value = null;
  previewError.value = "";
  confirmDomain.value = "";
  submitting.value = false;
  restoreKey = "";
}
const labels: Record<string, string> = {
  verified: "已核对",
  missing: "资料缺失",
  mismatch: "资料不一致",
  changed: "状态有变化",
  unavailable: "暂未核对",
  restoring: "恢复中",
  needs_attention: "需要核对",
};
const pendingRestore = (item: ArchivedSite) => ["restoring", "needs_attention"].includes(item.state || "");
function sourceLabel(item: ArchivedSite): string {
  if (pendingRestore(item)) return "原恢复任务保留中";
  if (item.integrity === "unavailable") return "暂未核对";
  if (item.integrity === "mismatch") return "资料不一致";
  return item.evidence?.source === "manifest" ? "长期归档清单"
    : item.evidence?.source === "legacy_transaction" ? "旧版归档记录" : "未找到恢复资料";
}
async function load() {
  const current = ++generation;
  loading.value = true;
  error.value = "";
  checkedAt.value = "";
  items.value = [];
  selected.value = null;
  detailVisible.value = false;
  resetPreview();
  try {
    const params = new URLSearchParams({ page: String(page.value), page_size: String(pageSize.value), q: query.value.trim() });
    const result = await props.api<Inventory>(`/sites/archives?${params}`);
    if (current !== generation || !visible.value) return;
    items.value = result.items;
    total.value = result.total;
    error.value = result.error || "";
    checkedAt.value = result.checked_at || "";
  } catch (e) {
    if (current !== generation || !visible.value) return;
    error.value = (e as Error).message;
    total.value = 0;
  } finally {
    if (current === generation) loading.value = false;
  }
}
function search() { page.value = 1; void load(); }
function resize() { page.value = 1; void load(); }
function inspect(item: ArchivedSite) { resetPreview(); selected.value = item; detailVisible.value = true; }
async function inspectRestoreConditions() {
  const item = selected.value;
  if (!item || pendingRestore(item) || submitting.value) return;
  const current = ++previewGeneration;
  previewVisible.value = true;
  previewLoading.value = true;
  preview.value = null;
  previewError.value = "";
  try {
    const result = await props.api<RestorePreview>(`/sites/archives/${item.id}/restore-preview`);
    if (current !== previewGeneration || !previewVisible.value || !visible.value || !detailVisible.value || selected.value?.id !== item.id) return;
    preview.value = result;
    confirmDomain.value = "";
    restoreKey = "";
  } catch (e) {
    if (current === previewGeneration && previewVisible.value) previewError.value = (e as Error).message;
  } finally {
    if (current === previewGeneration) previewLoading.value = false;
  }
}
async function restoreArchive() {
  const currentPreview = preview.value;
  if (submitting.value || !currentPreview?.restore_supported || !currentPreview.prerequisites_met || !currentPreview.site.evidence || confirmDomain.value !== currentPreview.site.domain) return;
  const current = previewGeneration;
  const item = currentPreview.site;
  restoreKey ||= randomId();
  submitting.value = true;
  previewError.value = "";
  try {
    const result = await props.api<{ job_id: string }>(`/sites/archives/${item.id}/restore`, "POST", {
      expected_snapshot_sha256: item.evidence!.snapshot_sha256,
      confirm_domain: confirmDomain.value,
    }, restoreKey);
    emit("changed");
    if (current !== previewGeneration || !previewVisible.value) return;
    detailVisible.value = false;
    resetPreview();
    ElMessage.success("恢复任务已提交，关闭窗口后仍会继续");
    emit("job", result.job_id);
    void load();
  } catch (e) {
    if (current === previewGeneration && previewVisible.value) previewError.value = (e as Error).message;
  } finally {
    if (current === previewGeneration) submitting.value = false;
  }
}
watch(previewVisible, (open) => { if (!open) resetPreview(); });
watch(detailVisible, (open) => { if (!open) resetPreview(); });
watch(visible, (open) => {
  if (open) { query.value = ""; page.value = 1; void load(); }
  else { ++generation; loading.value = false; selected.value = null; detailVisible.value = false; resetPreview(); }
});
</script>

<template>
  <el-dialog v-model="visible" title="已归档网站" width="min(1180px, calc(100vw - 24px))" top="6vh" class="site-archives-dialog" destroy-on-close>
    <p class="archive-intro">归档保留网站原文件与配置。查看原域名、PHP 版本及恢复资料，核对结果以本次读取为准。</p>
    <div class="archive-toolbar">
      <el-input v-model="query" placeholder="搜索原域名、网站名称或标识" :prefix-icon="Search" :maxlength="100" clearable :disabled="loading" @keyup.enter="search" @clear="search" />
      <el-button type="primary" :disabled="loading" @click="search">搜索</el-button>
      <el-button :icon="Refresh" :loading="loading" @click="load">重新核对</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" show-icon class="archive-alert" />
    <div v-loading="loading" class="archive-table-wrap" tabindex="0" aria-label="已归档网站列表，可横向滚动">
      <table class="archive-table">
        <thead><tr><th>原域名 / 网站名称</th><th>PHP 版本</th><th>归档时间</th><th>恢复资料</th><th>核对结果</th><th>操作</th></tr></thead>
        <tbody>
          <tr v-for="item in items" :key="item.id">
            <td><strong>{{ item.domain }}</strong><span class="archive-subline">{{ item.name }}</span></td>
            <td>{{ item.php_version_id ? item.php_version_id.replace('php-', 'PHP ') : '静态网站' }}</td>
            <td>{{ formatPanelDateTime(item.archived_at) }}</td>
            <td>{{ sourceLabel(item) }}</td>
            <td><el-tag :type="item.integrity === 'verified' ? 'success' : item.integrity === 'unavailable' ? 'info' : 'warning'" size="small">{{ labels[item.integrity] || '需核对' }}</el-tag></td>
            <td><el-button link type="primary" @click="inspect(item)">查看资料</el-button><el-button v-if="item.restore_job_id" link type="primary" @click="emit('job', item.restore_job_id)">查看任务</el-button></td>
          </tr>
        </tbody>
      </table>
      <el-empty v-if="!loading && !error && !items.length" description="没有符合条件的已归档网站" :image-size="70" />
    </div>
    <div class="archive-footer">
      <span>{{ checkedAt ? `核对时间：${formatPanelDateTime(checkedAt)}` : '恢复资料尚未完成核对' }}</span>
      <el-pagination v-model:current-page="page" v-model:page-size="pageSize" :total="total" :page-sizes="[10, 20, 50]" layout="total, sizes, prev, pager, next" :disabled="loading" @current-change="load" @size-change="resize" />
    </div>
    <template #footer><el-button @click="visible = false">关闭</el-button></template>
  </el-dialog>
  <el-dialog v-model="detailVisible" title="归档恢复资料" width="min(650px, calc(100vw - 24px))" top="8vh" append-to-body destroy-on-close>
    <div v-if="selected" class="archive-details">
      <el-alert :title="selected.detail" :type="selected.integrity === 'verified' ? 'success' : 'warning'" :closable="false" show-icon />
      <dl>
        <dt>网站名称</dt><dd>{{ selected.name }}</dd>
        <dt>原主域名</dt><dd>{{ selected.domain }}</dd>
        <dt>原站点标识</dt><dd>{{ selected.slug }}</dd>
        <dt>附加域名</dt><dd>{{ selected.domains.join('、') || '无' }}</dd>
        <dt>原 PHP 版本</dt><dd>{{ selected.php_version_id || '静态网站' }}</dd>
        <dt>归档时间</dt><dd>{{ formatPanelDateTime(selected.archived_at) }}</dd>
        <dt>资料来源</dt><dd>{{ sourceLabel(selected) }}</dd>
        <template v-if="selected.evidence">
          <dt>归档前状态</dt><dd>{{ selected.evidence.original_enabled ? '启用' : '停用' }}</dd>
          <dt>归档任务</dt><dd>{{ selected.evidence.job_id }}</dd>
          <dt>资料 SHA-256</dt><dd>{{ selected.evidence.snapshot_sha256 }}</dd>
        </template>
      </dl>
      <el-alert :title="pendingRestore(selected) ? '原恢复任务正在执行或需要核对，请查看任务详情。' : '先核对域名冲突、PHP 和证书条件，再输入完整主域名确认恢复。检查过程不会启动网站。'" type="info" :closable="false" />
    </div>
    <template #footer><el-button v-if="selected?.restore_job_id" type="primary" @click="emit('job', selected.restore_job_id)">查看任务</el-button><el-button v-if="selected && !pendingRestore(selected)" type="primary" @click="inspectRestoreConditions">核对恢复条件</el-button><el-button @click="detailVisible = false">关闭</el-button></template>
  </el-dialog>
  <el-dialog v-model="previewVisible" title="恢复条件核对" width="min(800px, calc(100vw - 24px))" top="6vh" append-to-body destroy-on-close>
    <div v-loading="previewLoading" class="archive-preview-body" tabindex="0" aria-label="恢复条件检查，可上下滚动">
      <p class="archive-intro">检查不会改写归档、启动 PHP 或预留域名。提交恢复时会重新核对，并按归档前的状态恢复网站。</p>
      <el-alert v-if="previewError" :title="previewError" type="error" :closable="false" show-icon />
      <template v-if="preview">
        <el-alert :title="!preview.prerequisites_met ? '存在尚未通过的条件，请先处理下列问题。' : preview.restore_supported ? '本次列出的条件均已通过，可以确认恢复。' : '条件已核对；当前安装版本不支持自动恢复，请保留归档资料。'" :type="preview.prerequisites_met ? 'success' : 'warning'" :closable="false" show-icon />
        <div class="archive-preview-identity">
          <strong>{{ preview.site.domain }}</strong>
          <span>网站 ID：{{ preview.site.id }}</span>
          <span>{{ preview.checked_at ? `核对时间：${formatPanelDateTime(preview.checked_at)}` : '服务器恢复资料尚未完成核对' }}</span>
          <span v-if="preview.original_pool_active !== undefined">归档前 PHP 池：{{ preview.original_pool_active ? '运行' : '停用' }}；开机启动：{{ preview.original_pool_enabled ? '启用' : '禁用' }}</span>
        </div>
        <ul class="archive-preview-checks" aria-label="归档恢复条件">
          <li v-for="check in preview.checks" :key="check.key">
            <div><strong>{{ check.label }}</strong><el-tag :type="check.state === 'pass' ? 'success' : check.state === 'unavailable' ? 'info' : 'warning'" size="small">{{ check.state === 'pass' ? '通过' : check.state === 'unavailable' ? '暂未核对' : '需处理' }}</el-tag></div>
            <p v-if="check.state !== 'pass' || check.detail !== '已核对'">{{ check.detail }}</p>
          </li>
        </ul>
        <el-form v-if="preview.restore_supported" class="archive-restore-confirm" label-position="top" @submit.prevent="restoreArchive">
          <el-form-item label="输入完整主域名确认恢复">
            <el-input v-model="confirmDomain" :placeholder="preview.site.domain" :disabled="submitting || !preview.prerequisites_met" autocomplete="off" @keyup.enter="restoreArchive" />
          </el-form-item>
          <p>恢复原网站文件、域名、PHP 版本及运行状态。执行结果可在任务详情中查看。</p>
        </el-form>
      </template>
    </div>
    <template #footer><el-button v-if="preview?.restore_supported" type="primary" :loading="submitting" :disabled="!preview.prerequisites_met || confirmDomain !== preview.site.domain || !preview.site.evidence || previewLoading" @click="restoreArchive">确认恢复</el-button><el-button :loading="previewLoading" :disabled="submitting" :icon="Refresh" @click="inspectRestoreConditions">重新核对</el-button><el-button @click="previewVisible = false">关闭</el-button></template>
  </el-dialog>
</template>

<style scoped>
.archive-intro { margin: 0 0 16px; color: var(--el-text-color-secondary); line-height: 1.7; }
.archive-toolbar { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 16px; }
.archive-toolbar .el-input { flex: 1 1 260px; min-width: 0; }
.archive-toolbar .el-button + .el-button { margin-left: 0; }
.archive-alert { margin-bottom: 14px; }
.archive-table-wrap { overflow-x: auto; max-height: 52vh; border: 1px solid var(--el-border-color-lighter); border-radius: 5px; }
.archive-table { width: 100%; min-width: 960px; border-collapse: collapse; text-align: left; }
.archive-table th, .archive-table td { padding: 13px 14px; border-bottom: 1px solid var(--el-border-color-lighter); }
.archive-table th { position: sticky; top: 0; background: var(--el-fill-color-light); font-weight: 500; white-space: nowrap; z-index: 1; }
.archive-table strong { display: block; color: var(--el-color-primary); font-weight: 500; overflow-wrap: anywhere; max-width: 260px; }
.archive-subline { display: block; font-size: 12px; color: var(--el-text-color-secondary); margin-top: 4px; }
.archive-footer { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; padding-top: 16px; }
.archive-footer > span { font-size: 12px; color: var(--el-text-color-secondary); }
.archive-footer .el-pagination { max-width: 100%; overflow-x: auto; }
.archive-details dl { display: grid; grid-template-columns: 100px minmax(0, 1fr); gap: 13px 14px; margin: 20px 0; }
.archive-details dt { color: var(--el-text-color-secondary); }
.archive-details dd { margin: 0; overflow-wrap: anywhere; }
.archive-preview-body { min-height: 120px; max-height: calc(82vh - 108px); overflow-y: auto; padding-right: 5px; }
.archive-preview-identity { display: grid; gap: 8px; margin: 16px 0; overflow-wrap: anywhere; }
.archive-preview-identity span { color: var(--el-text-color-secondary); font-size: 12px; }
.archive-preview-checks { list-style: none; margin: 0; padding: 0; }
.archive-preview-checks li { padding: 10px 0; border-top: 1px solid var(--el-border-color-lighter); }
.archive-preview-checks li > div { display: flex; gap: 12px; align-items: center; justify-content: space-between; }
.archive-preview-checks strong { font-weight: 500; }
.archive-preview-checks p { margin: 6px 0 0; color: var(--el-text-color-secondary); overflow-wrap: anywhere; line-height: 1.6; }
.archive-restore-confirm { border-top: 1px solid var(--el-border-color-lighter); padding-top: 16px; margin-top: 12px; }
.archive-restore-confirm p { margin: 0; color: var(--el-text-color-secondary); line-height: 1.6; }
@media (max-width: 540px) {
  .archive-table-wrap { max-height: 46vh; }
  .archive-details dl { grid-template-columns: 86px minmax(0, 1fr); gap: 12px 8px; }
}
</style>
