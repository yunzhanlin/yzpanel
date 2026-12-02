<script setup lang="ts">
import { onUnmounted, ref, watch } from 'vue';
import { ElMessageBox } from 'element-plus';

type Version = { sha256: string; size: number; mode: number };
type Report = {
  site_id: string; path: string; baseline: Version; current: Version | null;
  expected_sha: string; state: 'ready' | 'matches' | 'restored';
  previous_sha256?: string; audit_saved?: boolean; undo?: boolean; undo_saved?: boolean;
};
const props = defineProps<{
  active: boolean;
  canUndo: boolean;
  selection?: {siteID: string; path: string};
  sites: { id: string; name: string; domain: string }[];
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
}>();
const siteID = ref('');
const filePath = ref('');
const report = ref<Report>();
const busy = ref(false);
const message = ref('');
const error = ref('');
const digest = /^[0-9a-f]{64}$/;
const endpoint = '/app-modules/file-monitor/';
let generation = 0;

function reset() {
  generation++;
  report.value = undefined;
  busy.value = false;
  message.value = '';
  error.value = '';
}
watch(() => [props.active, props.canUndo, siteID.value, filePath.value], reset, {flush:'sync'});
watch(() => props.selection, selection => {
  siteID.value = selection?.siteID ?? '';
  filePath.value = selection?.path ?? '';
}, {immediate:true});
onUnmounted(reset);

function validVersion(value: Version) {
  return !!value && digest.test(value.sha256) && Number.isSafeInteger(value.size) && value.size >= 0 &&
    value.size <= 8 * 1024 * 1024 && Number.isInteger(value.mode) && value.mode >= 0 && value.mode <= 0o777;
}
function verify(result: Report, site: string, path: string, states: Report['state'][], undo: boolean) {
  if (!result || result.site_id !== site || result.path !== path || !digest.test(result.expected_sha) ||
      (result.undo === true) !== undo || !states.includes(result.state) || !validVersion(result.baseline) ||
      (result.current !== null && !validVersion(result.current))) throw Error('备份恢复回执无法核对，请重新读取。');
}

async function preview(undo = false) {
  if (!props.active || (undo && !props.canUndo) || busy.value || !siteID.value || !filePath.value) return;
  reset();
  const ticket = generation;
  const site = siteID.value;
  const path = filePath.value;
  busy.value = true;
  try {
    const result = await props.api<Report>(endpoint+(undo ? 'undo-preview' : 'restore-preview'), 'POST', {site_id:site, path});
    if (ticket !== generation) return;
    verify(result, site, path, ['ready','matches'], undo);
    report.value = result;
  } catch (cause) {
    if (ticket === generation) error.value = cause instanceof Error ? cause.message : '备份核对失败。';
  } finally {
    if (ticket === generation) busy.value = false;
  }
}
async function restore() {
  const original = report.value;
  if (!props.active || busy.value || original?.state !== 'ready' || (original.undo && !props.canUndo)) return;
  const undo = original.undo === true;
  const ticket = generation;
  busy.value = true;
  error.value = '';
  try {
    const source = undo ? '上次恢复前的已核对副本' : '已核对的签名基线';
    await ElMessageBox.confirm('将「' + original.path + '」恢复为' + source + '中的内容？',
      undo ? '撤销上次恢复' : '恢复基线文件', {
        confirmButtonText:undo ? '确认撤销' : '恢复文件', cancelButtonText:'取消', type:'warning',
      });
  } catch {
    if (ticket === generation) busy.value = false;
    return;
  }
  if (ticket !== generation) return;
  try {
    const result = await props.api<Report>(endpoint+(undo ? 'undo-file' : 'restore-file'), 'POST', {
      site_id:original.site_id, path:original.path, expected_sha:original.expected_sha,
    });
    if (ticket !== generation) return;
    verify(result, original.site_id, original.path, ['restored'], undo);
    if (result.expected_sha !== original.expected_sha || result.baseline.sha256 !== original.baseline.sha256 ||
        result.previous_sha256 !== (original.current?.sha256 ?? undefined)) throw Error('恢复结果无法核对。');
    report.value = undefined;
    const notices = [undo ? '已撤销上次恢复并核对文件。' : '已恢复并核对文件。'];
    if (result.undo_saved === false) notices.push('未能记录撤销凭据，请核对备份存储。');
    if (result.audit_saved === false) notices.push('操作审计保存失败，请核对面板存储。');
    message.value = notices.join('');
  } catch (cause) {
    if (ticket === generation) {
      report.value = undefined;
      error.value = (cause instanceof Error ? cause.message : '恢复结果无法核对。') + ' 请重新核对当前文件。';
    }
  } finally {
    if (ticket === generation) busy.value = false;
  }
}
</script>

<template>
  <section aria-label="基线文件恢复" class="baseline-restore">
    <form @submit.prevent="preview()">
      <label>网站
        <select v-model="siteID" :disabled="busy" required>
          <option value="">请选择网站</option>
          <option v-for="site in sites" :key="site.id" :value="site.id">{{site.name}} · {{site.domain}}</option>
        </select>
      </label>
      <label>相对文件路径
        <input v-model="filePath" placeholder="例如 assets/style.css" maxlength="1024" :disabled="busy" required />
      </label>
      <div class="restore-actions">
        <el-button native-type="submit" :disabled="busy || !siteID || !filePath">核对文件</el-button>
        <el-button v-if="canUndo" :disabled="busy || !siteID || !filePath" @click="preview(true)">核对上次恢复</el-button>
      </div>
    </form>
    <p v-if="error" role="alert">{{error}}</p>
    <p v-if="message" role="status">{{message}}</p>
    <template v-if="report">
      <dl>
        <dt>{{report.undo ? '恢复前副本' : '签名备份'}}</dt><dd>{{report.baseline.size}} 字节 · <code>{{report.baseline.sha256}}</code></dd>
        <dt>当前文件</dt><dd v-if="report.current">{{report.current.size}} 字节 · <code>{{report.current.sha256}}</code></dd>
        <dd v-else>文件已缺失</dd>
      </dl>
      <p v-if="report.state==='matches'" role="status">当前文件已符合签名基线。</p>
      <template v-else>
        <p v-if="report.current && !report.undo">恢复前会保留当前文件内容。</p>
        <el-button type="primary" :disabled="busy" @click="restore">{{report.undo ? '撤销上次恢复' : '恢复基线文件'}}</el-button>
      </template>
    </template>
  </section>
</template>

<style scoped>
.baseline-restore{min-width:0}.baseline-restore form{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));align-items:end;gap:12px}.baseline-restore label{display:grid;gap:6px}.baseline-restore input,.baseline-restore select{width:100%;min-height:34px;box-sizing:border-box;border:1px solid var(--el-border-color);border-radius:4px;background:var(--el-bg-color);color:var(--el-text-color-primary);padding:0 8px}.restore-actions{display:flex;flex-wrap:wrap;gap:8px}.restore-actions :deep(.el-button+.el-button){margin-left:0}.baseline-restore dl{display:grid;grid-template-columns:auto minmax(0,1fr);gap:8px 12px;margin:16px 0}.baseline-restore dd{margin:0;overflow-wrap:anywhere}code{font-size:12px}
</style>
