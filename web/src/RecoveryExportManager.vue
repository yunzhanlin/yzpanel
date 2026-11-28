<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { apiURL, panelBase } from "./panelBase";
import { formatPanelDateTime } from "./panelTime";
import { randomId } from "./randomId";
import { dispatchRecoveryExport, encodeRecoveryExportRequest, readRecoveryExportRequest, recoveryExportPending, type RecoveryExportRequest } from "./recoveryExportRequest";

interface Snapshot { id: string; created_at: string; schema: number; arch: string }
interface Export { id: string; backup: Snapshot; native_waf: boolean; state: string; phase: string; bytes: number; sha256?: string; members: number; native_waf_components: number; error?: string; created_at: string }
interface Preview { export_id: string; collection_id: string; format: string; schema: number; architecture: string; architecture_matches: boolean; snapshot_sha256: string; members: number; native_waf_components: number; plain_bytes: number; cipher_bytes: number; cipher_sha256: string; authenticated: boolean; destination_written: boolean; whole_machine_restored: boolean; limitations: string[] }
const props = defineProps<{ actor: string; csrf: string; api: <T>(path: string, method?: string, body?: unknown, key?: string) => Promise<T>; snapshots: Snapshot[] }>();
const items = ref<Export[]>([]), loading = ref(false), error = ref(""), dialog = ref(false), saving = ref(false);
const snapshot = ref(""), native = ref(false), password = ref(""), resume = ref<Export>();
const record = ref<RecoveryExportRequest>(), ready = ref(false), journalError = ref(""), submitError = ref(""), originalForm = ref(false);
const pending = computed(() => recoveryExportPending(record.value));
const canCreate = computed(() => ready.value && !pending.value && !saving.value && !loading.value && !error.value && !!props.snapshots.length && !items.value.some(v => ["reserved","running","interrupted"].includes(v.state)));
const previewDialog = ref(false), previewLoading = ref(false), previewPassword = ref(""), previewError = ref("");
const previewItem = ref<Export>(), previewReport = ref<Preview>();
let generation = 0, readSequence = 0, disposed = false;
const entry = panelBase();
const storageKey = () => `panel:${entry}:recovery-export:v1:${props.actor}`;
function save(value: RecoveryExportRequest) {
  if (disposed || props.actor !== value.actor) throw Error("账号已改变，原请求未继续");
  const raw = encodeRecoveryExportRequest(value, props.actor);
  sessionStorage.setItem(storageKey(), raw);
  if (sessionStorage.getItem(storageKey()) !== raw) throw Error("恢复集合原请求无法读回，未继续提交");
}
function clearPreview() { previewPassword.value = ""; previewReport.value = undefined; previewItem.value = undefined; previewError.value = ""; }
function loadAccount() {
  ++generation; ++readSequence;
  saving.value = false; loading.value = false; ready.value = false; items.value = []; record.value = undefined;
  password.value = ""; dialog.value = false; resume.value = undefined; originalForm.value = false;
  previewDialog.value = false; previewLoading.value = false; clearPreview();
  error.value = ""; journalError.value = ""; submitError.value = "";
  try {
    if (!props.actor || props.actor.length > 80) throw Error("当前账号身份不可核对");
    const raw = sessionStorage.getItem(storageKey());
    if (raw !== null) record.value = readRecoveryExportRequest(raw, props.actor);
    ready.value = true;
  } catch (e) { journalError.value = e instanceof Error ? e.message : "恢复集合请求记录不可读取"; }
  void refresh();
}
function openPreview(item: Export) { previewItem.value = item; previewPassword.value = ""; previewError.value = ""; previewReport.value = undefined; previewDialog.value = true; }
async function checkPreview() {
  if (previewLoading.value || !previewItem.value || previewPassword.value.length < 12 || previewPassword.value.length > 256) return;
  const epoch = generation, original = previewItem.value;
  const active = () => !disposed && epoch === generation && previewItem.value === original;
  previewLoading.value = true; previewError.value = ""; previewReport.value = undefined;
  try { const value = await props.api<Preview>(`/backups/recovery-exports/${original.id}/preview`, "POST", {passphrase:previewPassword.value}); if (active()) previewReport.value = value; }
  catch (e) { if (active()) previewError.value = e instanceof Error ? e.message : "集合核验失败"; }
  finally { if (active()) { previewPassword.value = ""; previewLoading.value = false; } }
}
const state = (s: string) => ({reserved:"等待执行",running:"正在生成",interrupted:"需要继续",failed:"生成失败",succeeded:"已核验"}[s] || s);
const phase = (s: string) => ({waiting_executor:"等待执行器",waiting_memory:"等待可用内存",control:"核对控制备份",native_engine:"保存WAF引擎",native_logs:"保存WAF日志历史",set:"打包恢复集合",verify:"核验完整集合",complete:"生成完成"}[s] || s);
const size = (n: number) => n >= 1048576 ? `${(n/1048576).toFixed(1)} MB` : `${(n/1024).toFixed(1)} KB`;
async function refresh() {
  if (loading.value || disposed) return;
  const epoch = generation, sequence = ++readSequence;
  const active = () => !disposed && epoch === generation && sequence === readSequence;
  loading.value = true;
  try { const value = await props.api<{exports: Export[]}>("/backups/recovery-exports"); if (active()) { items.value = value.exports; error.value = ""; } }
  catch (e) { if (active()) error.value = e instanceof Error ? e.message : "读取恢复集合失败"; }
  finally { if (active()) loading.value = false; }
}
function create() { if (!canCreate.value) return; snapshot.value = props.snapshots[0]?.id || ""; native.value = false; password.value = ""; originalForm.value = false; submitError.value = ""; resume.value = undefined; dialog.value = true; }
function openOriginal() {
  if (!pending.value || !ready.value || saving.value || !record.value) return;
  snapshot.value = record.value.snapshot_id; native.value = record.value.native_waf; password.value = ""; originalForm.value = true; resume.value = undefined; submitError.value = ""; dialog.value = true;
}
function continueExport(item: Export) { if (pending.value || saving.value || !ready.value) return; resume.value = item; snapshot.value = item.backup.id; native.value = item.native_waf; password.value = ""; originalForm.value = false; submitError.value = ""; dialog.value = true; }
async function finishOriginal() {
  if (!pending.value || !record.value || saving.value) return;
  const original = record.value, epoch = generation;
  saving.value = true;
  try {
    await ElMessageBox.confirm("只结束本页后续提交，不会取消服务器任务。原请求仍可能已登记；请先保留原编号并在集合列表核对。", "结束后续提交", {confirmButtonText:"保留记录并结束",cancelButtonText:"返回核对"});
    if (disposed || epoch !== generation || record.value !== original) return;
    const value = {...original, closed:true}; save(value); record.value = value;
  } catch (e) { if (!disposed && epoch === generation && e instanceof Error) journalError.value = e.message; }
  finally { if (epoch === generation) saving.value = false; }
}
async function submit() {
  if (saving.value || !ready.value || password.value.length < 12 || password.value.length > 256 || !snapshot.value) return;
  const epoch = generation, actor = props.actor, existing = resume.value;
  const active = () => !disposed && epoch === generation && props.actor === actor;
  saving.value = true; submitError.value = "";
  try {
    const me = await props.api<{username:string}>("/me");
    if (!active()) return;
    if (me.username !== actor) throw Error("登录账号已改变，请重新读取原请求");
    ++readSequence; loading.value = false; // A pre-dispatch list cannot replace a later result.
    let result: Export | undefined;
    if (existing) {
      result = await props.api<Export>(`/backups/recovery-exports/${existing.id}/resume`, "POST", {passphrase:password.value});
      if (!active()) return;
      if (result.id !== existing.id || result.backup?.id !== existing.backup.id || result.native_waf !== existing.native_waf) throw Error("原集合回执身份不可核对");
    } else {
      if (!originalForm.value) {
        record.value = {format:1, actor, key:randomId(), snapshot_id:snapshot.value, native_waf:native.value, state:"prepared", export_id:"", closed:false};
        originalForm.value = true;
      }
      const original = record.value;
      if (!original || !recoveryExportPending(original)) throw Error("原恢复集合请求不可继续");
      result = await dispatchRecoveryExport<Export>(original, password.value, {
        active:() => active() && record.value === original,
        save:value => { if (!active() || record.value !== original) throw Error("会话或原请求已变化"); save(value); },
        post:(body,key) => props.api("/backups/recovery-exports", "POST", body, key),
      });
    }
    if (!active() || !result) return;
    items.value = [result, ...items.value.filter(v => v.id !== result.id)];
    resume.value = result; dialog.value = false;
    if (result.error) ElMessage.warning(result.error);
    else ElMessage.success("恢复集合已登记，按原任务编号继续核对");
    await refresh();
  } catch (e) { if (active()) submitError.value = e instanceof Error ? e.message : "回复尚未确认，请保留原编号"; }
  finally { if (active()) { password.value = ""; saving.value = false; } }
}
watch(() => [props.actor, props.csrf], loadAccount, {immediate:true, flush:"sync"});
let timer: ReturnType<typeof setInterval> | undefined;
onMounted(() => { timer = setInterval(() => { if (items.value.some(v => ["reserved","running"].includes(v.state))) void refresh(); },5000); });
onUnmounted(() => { disposed = true; ++generation; if (timer) clearInterval(timer); password.value = ""; clearPreview(); });
</script>

<template>
  <section class="panel-card recovery-exports" aria-label="恢复集合">
    <div class="export-toolbar"><div><h2>恢复集合</h2><p>把控制备份、已登记网站和数据库归档一起保存，便于迁移到新服务器。</p></div><el-button type="primary" plain :disabled="!canCreate" @click="create">创建恢复集合</el-button><el-button :loading="loading" @click="refresh">刷新</el-button></div>
    <div v-if="journalError || pending || record?.closed" class="export-request" role="region" aria-label="恢复集合原请求">
      <el-alert v-if="journalError" :title="journalError" type="warning" :closable="false" />
      <template v-if="record">
        <strong>{{ record.closed ? '本页已结束后续提交，服务器任务仍需核对' : '原恢复集合请求待核对' }}</strong>
        <code>原请求：{{ record.key }}</code><code>控制备份：{{ record.snapshot_id }}</code>
        <p>{{ record.native_waf ? '包含WAF引擎和日志' : '网站与数据库' }}。刷新只读取状态；使用原密码明确继续，不创建替代编号。</p>
        <div v-if="pending" class="export-actions"><el-button :disabled="saving || !ready" @click="openOriginal">核对原恢复集合请求</el-button><el-button :disabled="saving || !ready" @click="finishOriginal">结束后续提交</el-button></div>
      </template>
      <el-button v-if="!ready" :disabled="saving" @click="loadAccount">重新读取请求记录</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <el-empty v-if="!items.length && !error" description="尚未创建恢复集合" :image-size="40" />
    <div v-else class="export-list">
      <article v-for="item in items" :key="item.id">
        <div class="export-summary"><strong>{{ state(item.state) }} · {{ item.id.slice(0,8) }}</strong><small>{{ formatPanelDateTime(item.created_at) }} · {{ item.native_waf ? '包含WAF引擎和日志' : '网站与数据库' }}</small><p v-if="item.state === 'running' || item.state === 'reserved' || item.phase === 'waiting_memory'">{{ phase(item.phase) }}</p><p v-if="item.error" class="export-error">{{ item.error }}</p><small v-if="item.state === 'succeeded'">{{ size(item.bytes) }} · {{ item.members }} 项业务归档 · {{ item.native_waf_components }} 项WAF组件</small><code v-if="item.sha256">SHA-256 {{ item.sha256 }}</code></div>
        <div class="export-actions"><el-button v-if="['reserved','interrupted'].includes(item.state)" :disabled="pending || saving || !ready" @click="continueExport(item)">输入原密码继续</el-button><el-button v-if="item.state === 'succeeded'" :disabled="saving" @click="openPreview(item)">核验集合</el-button><el-button v-if="item.state === 'succeeded'" tag="a" type="primary" plain :href="apiURL(`/backups/recovery-exports/${item.id}/download`)">下载集合</el-button></div>
      </article>
    </div>
    <el-dialog v-model="dialog" :title="resume ? '继续原恢复集合' : originalForm ? '核对原恢复集合请求' : '创建恢复集合'" width="540px" :close-on-click-modal="!saving" :close-on-press-escape="!saving" :show-close="!saving" @closed="password = ''">
      <p>先完成业务备份收集，再创建控制备份。每份归档属于各自时间点；集合生成完成后会核验全部内容。</p>
      <el-alert v-if="submitError" :title="submitError" type="warning" :closable="false" />
      <code v-if="originalForm && record" class="export-request-id">原请求：{{ record.key }}<br>控制备份：{{ record.snapshot_id }}</code>
      <el-form label-position="top" @submit.prevent="submit">
        <el-form-item label="控制备份"><el-select v-model="snapshot" :disabled="!!resume || originalForm || saving" aria-label="恢复集合控制备份" style="width:100%"><el-option v-for="item in snapshots" :key="item.id" :value="item.id" :label="`${formatPanelDateTime(item.created_at)} · ${item.arch} · schema ${item.schema}`" /></el-select></el-form-item>
        <el-form-item><el-checkbox v-model="native" :disabled="!!resume || originalForm || saving">包含原生WAF引擎和日志历史</el-checkbox><small class="export-help">已启用原生WAF时勾选。控制备份中的防护配置须与当前配置一致。</small></el-form-item>
        <el-form-item label="原控制备份的恢复密码"><el-input v-model="password" type="password" show-password autocomplete="off" aria-label="恢复集合密码" minlength="12" maxlength="256" :disabled="saving" /></el-form-item>
      </el-form>
      <p class="export-help">密码不会保存。服务中断时使用同一编号重新输入原密码；原材料会保留。</p>
      <template #footer><el-button :disabled="saving" @click="dialog = false">取消</el-button><el-button type="primary" :loading="saving" :disabled="!ready || !snapshot || password.length < 12 || password.length > 256" @click="submit">{{ resume ? '继续原任务' : originalForm ? '按原请求继续' : '开始生成' }}</el-button></template>
    </el-dialog>
    <el-dialog v-model="previewDialog" title="核验恢复集合" width="640px" :close-on-click-modal="!previewLoading" :close-on-press-escape="!previewLoading" :show-close="!previewLoading" @closed="clearPreview">
      <p>使用原恢复密码核验集合内的控制备份、业务归档和 WAF 组件。</p>
      <el-form label-position="top" @submit.prevent="checkPreview"><el-form-item label="原恢复密码"><el-input v-model="previewPassword" type="password" show-password autocomplete="off" aria-label="集合核验密码" minlength="12" maxlength="256" :disabled="previewLoading" /></el-form-item></el-form>
      <el-alert v-if="previewError" :title="previewError" type="error" :closable="false" />
      <div v-if="previewReport" class="preview-report">
        <el-alert title="集合内容认证通过" type="success" :closable="false" />
        <dl><div><dt>业务归档</dt><dd>{{ previewReport.members }} 项</dd></div><div><dt>WAF 组件</dt><dd>{{ previewReport.native_waf_components }} 项</dd></div><div><dt>快照版本</dt><dd>schema {{ previewReport.schema }}</dd></div><div><dt>架构</dt><dd>{{ previewReport.architecture }} · {{ previewReport.architecture_matches ? '与本机一致' : '与本机不一致' }}</dd></div><div><dt>文件大小</dt><dd>{{ size(previewReport.cipher_bytes) }}</dd></div></dl>
        <code>SHA-256 {{ previewReport.cipher_sha256 }}</code>
        <p class="export-help">本次只检查集合，没有写入恢复目录或执行网站、数据库和服务恢复。</p>
        <ul><li v-for="limitation in previewReport.limitations" :key="limitation">{{ limitation }}</li></ul>
      </div>
      <template #footer><el-button :disabled="previewLoading" @click="previewDialog = false">关闭</el-button><el-button type="primary" :loading="previewLoading" :disabled="previewPassword.length < 12 || previewPassword.length > 256" @click="checkPreview">开始核验</el-button></template>
    </el-dialog>
  </section>
</template>

<style scoped>
.recovery-exports{padding:20px;margin-bottom:16px}.export-toolbar{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.export-toolbar>div{flex:1;min-width:240px}.export-toolbar h2{margin:0;font-size:18px}.export-toolbar p,.export-help{color:var(--muted);font-size:13px;line-height:1.6}.export-list article{display:flex;gap:16px;align-items:center;padding:16px 0;border-top:1px solid var(--border)}.export-summary{flex:1;min-width:0}.export-summary small{display:block;color:var(--muted);margin-top:6px}.export-summary code{display:block;font-size:11px;overflow-wrap:anywhere;margin-top:6px}.export-summary p{margin:6px 0;font-size:13px}.export-error{color:var(--el-color-danger)}.export-actions{display:flex;gap:8px}.export-help{display:block;margin-top:6px}@media(max-width:600px){.recovery-exports{padding:16px}.export-list article{align-items:flex-start;flex-direction:column}.export-actions{width:100%;flex-wrap:wrap}.export-toolbar>div{min-width:0;flex-basis:100%}}
.preview-report{margin-top:16px}.preview-report dl>div{display:flex;gap:16px;padding:8px 0;border-bottom:1px solid var(--border)}.preview-report dt{min-width:84px;color:var(--muted)}.preview-report dd{margin:0;overflow-wrap:anywhere}.preview-report code{display:block;font-size:11px;overflow-wrap:anywhere;margin-top:12px}.preview-report ul{padding-left:20px;color:var(--muted);font-size:13px;line-height:1.6}
.export-request{padding:12px;border:1px solid var(--border);border-radius:6px;margin:12px 0;font-size:13px;overflow-wrap:anywhere}.export-request code,.export-request-id{display:block;overflow-wrap:anywhere;font-size:12px;margin:8px 0}.export-request p{line-height:1.6}.export-request .export-actions{flex-wrap:wrap}
</style>
