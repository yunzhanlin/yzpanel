<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";
import {boundNginxProgram,verifiedEngine,type EngineStatus} from "./wafEngineTargets";
interface Runtime { id: string; family: string; version: string; binary: string; status: string; extensions?: string[] }
interface Inspection {
	selection_state?:string;
  selected_id: string; binary: string; version: string; service_state: string; main_pid: number;
  running_binary: string; selection_matches_process: boolean; config_path: string; config_content: string;
  config_sha256: string; config_check_ok: boolean; config_check_output: string; checked_at: string;
}
const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  installed: Runtime[];
  activeNginx?: string;
  busy: (id: string) => boolean;
}>();
const emit = defineEmits<{ activate: [id: string]; references: [id: string]; sites: []; waf:[id:string] }>();
const open = ref(false), loading = ref(false), error = ref(""), tab = ref("status"), selected = ref("");
const info = ref<Inspection | null>(null);
interface Diagnostics {
  metrics: { tasks?: number; memory_bytes?: number; cpu_nanoseconds?: number };
  checked_at: string;
  metrics_error?: string;
  journal?: string;
  log_error?: string;
  log_truncated?: boolean;
  error_log_path: string;
  error_log?: string;
  error_log_missing?: boolean;
  error_log_error?: string;
  error_log_truncated?: boolean;
}
const diagnostics = ref<Diagnostics>();
const diagnosticsError = ref("");
const diagnosticsLoading = ref(false);
let diagnosticsRequest = 0;
const diagnosticsTab = computed(() => tab.value === "load" || tab.value === "logs");

async function refreshDiagnostics() {
  const current = ++diagnosticsRequest;
  diagnosticsLoading.value = true;
  diagnosticsError.value = "";
  diagnostics.value = undefined;
  try {
    const result = await props.api<Diagnostics>("/runtimes/nginx/diagnostics");
    if (current === diagnosticsRequest) diagnostics.value = result;
  } catch (cause) {
    if (current === diagnosticsRequest) diagnosticsError.value = (cause as Error).message;
  } finally {
    if (current === diagnosticsRequest) diagnosticsLoading.value = false;
  }
}
function metric(value: number | undefined, divisor = 1, suffix = "") {
  return value === undefined ? "未启用计数" : `${(value / divisor).toLocaleString("zh-CN", {maximumFractionDigits: 2})}${suffix}`;
}
watch(tab, () => {
  if (open.value && diagnosticsTab.value) void refreshDiagnostics();
});
const wafKnown=ref(false),engineKnown=ref(false),nativeRequired=ref(false),currentEngine=ref(""),engines=ref<EngineStatus[]>([]),wafError=ref("");
const versions = computed(() => props.installed.filter(item => item.family === "nginx"));
let request = 0;
const stateLabels: Record<string, string> = { active: "运行中", inactive: "已停止", failed: "启动失败", activating: "启动中", deactivating: "停止中", reloading: "重载中" };
async function refresh() {
  const token = ++request;
  loading.value = true; error.value = ""; info.value = null;wafKnown.value=false;engineKnown.value=false;wafError.value="";
  try {
    const results=await Promise.allSettled([props.api<Inspection>("/runtimes/nginx/inspection"),props.api<{status:{installed:boolean};settings:{body?:{engine_job_id:string}}}>("/software/nginx-waf/config"),props.api<{entries:EngineStatus[]}>("/software/nginx-waf/engines")]);
    if(token!==request)return;
    if(results[0].status==="fulfilled")info.value=results[0].value;else error.value=(results[0].reason as Error).message;
    if(results[1].status==="fulfilled"&&typeof results[1].value.status?.installed==="boolean"){
      wafKnown.value=true;nativeRequired.value=results[1].value.status.installed&&!!results[1].value.settings.body;
      currentEngine.value=results[1].value.settings.body?.engine_job_id||"";
    }else wafError.value="防火墙配置尚未核对，请刷新后再切换入口。";
    if(results[2].status==="fulfilled"&&Array.isArray(results[2].value.entries)){engines.value=results[2].value.entries;engineKnown.value=true;}
    else if(nativeRequired.value)wafError.value="原生引擎清单读取失败，不能判断目标兼容性。";
  } catch (e) {
    if (token === request) error.value = (e as Error).message;
  } finally { if (token === request) loading.value = false; }
}
function compatibility(id:string){
  if(!wafKnown.value)return {ready:false,label:"WAF状态待核对"};
  if(!nativeRequired.value)return {ready:true,label:"未绑定原生请求体引擎"};
  if(!engineKnown.value)return {ready:false,label:"引擎清单待核对"};
  return engines.value.some(x=>verifiedEngine(x)&&boundNginxProgram(x)===id)?{ready:true,label:"匹配引擎已核对"}:{ready:false,label:"需预构建匹配引擎"};
}
const currentProtectionKnown=computed(()=>!nativeRequired.value||engineKnown.value&&engines.value.some(x=>x.job_id===currentEngine.value&&verifiedEngine(x)&&boundNginxProgram(x)===info.value?.selected_id));
function prepareWaf(id:string){open.value=false;emit("waf",id);}
function inspect(id = "") { selected.value = id; tab.value = "status"; open.value = true; void refresh(); }
function close() { ++request; ++diagnosticsRequest; loading.value = false; diagnosticsLoading.value = false; diagnostics.value = undefined; }
watch(() => props.activeNginx, () => { if (open.value) void refresh(); });
defineExpose({ inspect });
</script>

<template>
  <el-dialog v-model="open" title="Nginx · 设置" width="880px" class="nginx-settings-dialog app-management-surface" :close-on-click-modal="false" @closed="close">
    <div class="nginx-settings-toolbar"><span>管理全机网站入口</span><el-button :loading="diagnosticsTab ? diagnosticsLoading : loading" @click="diagnosticsTab ? refreshDiagnostics() : refresh()">{{ tab === 'config' ? '重新校验配置' : tab === 'logs' ? '刷新日志' : '刷新状态' }}</el-button></div>
    <el-alert v-if="diagnosticsTab ? diagnosticsError : error" :title="diagnosticsTab ? diagnosticsError : error" type="error" :closable="false" />
    <el-tabs v-model="tab">
      <el-tab-pane label="服务状态" name="status">
        <div v-loading="loading" class="nginx-status-body">
          <template v-if="info">
            <el-alert :title="stateLabels[info.service_state] || info.service_state" :type="info.service_state === 'active' && info.selection_matches_process ? 'success' : 'warning'" :closable="false" />
            <dl class="nginx-status-grid">
              <dt>当前入口</dt><dd>{{ info.selected_id }}</dd>
              <dt>程序版本</dt><dd>{{ info.version }}</dd>
              <dt>入口程序</dt><dd><code>{{ info.binary }}</code></dd>
              <dt>主进程</dt><dd>{{ info.main_pid || '未运行' }}</dd>
              <dt>运行程序</dt><dd><code>{{ info.running_binary || '未运行' }}</code></dd>
              <dt>入口核对</dt><dd>{{ info.selection_matches_process ? '与当前入口一致' : '未确认一致，请核对任务和服务状态' }}</dd>
              <dt>检查时间</dt><dd>{{ formatPanelDateTime(info.checked_at) }}</dd>
            </dl>
            <el-alert v-if="selected && selected !== info.selected_id" :title="`卡片选择 ${selected}；全机实际入口为 ${info.selected_id}`" type="info" :closable="false" />
          </template>
        </div>
      </el-tab-pane>
      <el-tab-pane label="配置文件" name="config">
        <div v-loading="loading" class="nginx-status-body">
          <template v-if="info">
            <el-alert :title="info.config_check_ok ? '当前配置检查通过' : '当前配置检查失败'" :type="info.config_check_ok ? 'success' : 'error'" :closable="false" />
            <p class="nginx-config-path">{{ info.config_path }}</p>
            <pre class="nginx-config-code">{{ info.config_content }}</pre>
            <details><summary>配置检查输出与摘要</summary><pre class="nginx-config-code">{{ info.config_check_output }}
SHA-256: {{ info.config_sha256 }}</pre></details>
            <p class="nginx-settings-help">网站配置通过网站设置生成；修改域名、伪静态、反向代理或 SSL 时，先预览再应用。</p>
            <el-button @click="open = false; emit('sites')">管理网站配置</el-button>
          </template>
        </div>
      </el-tab-pane>
      <el-tab-pane label="已安装版本" name="versions">
        <p class="nginx-settings-help">安装版本可共存，全机网站共用一个入口。切换会先检查全部网站，失败时恢复旧版本。</p>
        <el-alert v-if="wafError" :title="wafError" type="warning" :closable="false"/>
        <el-alert v-if="info && info.selection_state!=='committed'" title="入口存在待恢复记录或提交状态未核对，暂不能切换；仍可为已安装版本预构建引擎。" type="warning" :closable="false"/>
        <el-alert v-else-if="nativeRequired && !currentProtectionKnown" title="当前入口的原生引擎尚未完整核对，请先核对或准备当前入口的引擎。" type="warning" :closable="false"/>
        <div v-for="item in versions" :key="item.id" class="nginx-version-row">
          <div><strong>{{ item.id === 'nginx-system' ? '系统 Nginx' : `Nginx ${item.version}` }}</strong><small>{{ item.binary }}</small><small>{{compatibility(item.id).label}}</small></div>
          <el-tag v-if="info?.selected_id === item.id && info.selection_state==='committed'" type="success">当前入口</el-tag>
          <div class="nginx-version-actions"><el-button :disabled="loading || !['installed','verified_base'].includes(item.status)" @click="prepareWaf(item.id)">预构建 WAF</el-button><el-button :disabled="loading || !!error || !info || props.busy(item.id)" @click="emit('references', item.id)">引用检查</el-button><el-button v-if="info?.selected_id !== item.id" type="primary" :disabled="loading || !!error || !info || info.selection_state!=='committed' || !info.selection_matches_process || !currentProtectionKnown || !compatibility(item.id).ready || props.busy(item.id) || !['installed', 'verified_base'].includes(item.status)" @click="emit('activate', item.id)">设为入口</el-button></div>
        </div>
      </el-tab-pane>
      <el-tab-pane label="负载状态" name="load" lazy>
        <section v-loading="diagnosticsLoading" class="nginx-status-body">
          <template v-if="diagnostics">
            <el-alert v-if="diagnostics.metrics_error" :title="diagnostics.metrics_error" type="warning" :closable="false" />
            <dl v-else class="nginx-status-grid">
              <dt>服务任务数</dt><dd>{{ metric(diagnostics.metrics.tasks) }}</dd>
              <dt>当前内存</dt><dd>{{ metric(diagnostics.metrics.memory_bytes, 1024 * 1024, ' MiB') }}</dd>
              <dt>累计 CPU 时间</dt><dd>{{ metric(diagnostics.metrics.cpu_nanoseconds, 1e9, ' 秒') }}</dd>
              <dt>采样时间</dt><dd>{{ formatPanelDateTime(diagnostics.checked_at) }}</dd>
            </dl>
          </template>
        </section>
      </el-tab-pane>
      <el-tab-pane label="错误日志" name="logs" lazy>
        <section v-loading="diagnosticsLoading" class="nginx-status-body">
          <template v-if="diagnostics">
            <h4>标准错误日志</h4>
            <p class="nginx-settings-help"><code>{{ diagnostics.error_log_path }}</code></p>
            <el-alert v-if="diagnostics.error_log_error" :title="diagnostics.error_log_error" type="warning" :closable="false" />
            <pre v-else-if="diagnostics.error_log" class="nginx-config-code">{{ diagnostics.error_log }}</pre>
            <el-empty v-else :description="diagnostics.error_log_missing ? '标准错误日志文件不存在' : '当前错误日志为空'" :image-size="52" />
            <p v-if="diagnostics.error_log_truncated" class="nginx-settings-help">已显示文件末尾的日志。</p>
            <h4>服务日志</h4>
            <p class="nginx-settings-help">Nginx systemd 服务最近 200 条警告及更高等级事件。各站请求错误可从「网站」查看。</p>
            <el-alert v-if="diagnostics.log_error" :title="diagnostics.log_error" type="warning" :closable="false" />
            <template v-else>
              <pre v-if="diagnostics.journal" class="nginx-config-code">{{ diagnostics.journal }}</pre>
              <el-empty v-else description="服务日志没有可显示的警告或错误" />
              <p v-if="diagnostics.log_truncated" class="nginx-settings-help">日志超过显示容量，仅显示本次查询读到的部分记录。</p>
            </template>
          </template>
        </section>
      </el-tab-pane>
    </el-tabs>
    <template #footer><el-button @click="open = false">关闭</el-button></template>
  </el-dialog>
</template>

<style scoped>
.nginx-settings-toolbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; color: var(--muted); }
.nginx-status-body { min-height: 180px; }
.nginx-status-grid { display: grid; grid-template-columns: 108px minmax(0, 1fr); gap: 12px 16px; margin: 20px 0; font-size: 13px; }
.nginx-status-grid dt { color: var(--muted); }
.nginx-status-grid dd { margin: 0; overflow-wrap: anywhere; }
.nginx-config-path, .nginx-settings-help { font-size: 13px; color: var(--muted); overflow-wrap: anywhere; line-height: 1.6; }
.nginx-config-code { max-height: 340px; overflow: auto; background: var(--panel-bg, #f2f5f8); border: 1px solid var(--border, #e4e9f0); border-radius: 5px; padding: 12px; white-space: pre-wrap; overflow-wrap: anywhere; font-size: 12px; }
.nginx-version-row { display: flex; align-items: center; gap: 10px; border-bottom: 1px solid var(--border, #e4e9f0); padding: 14px 0; }
.nginx-version-row > div:first-child { flex: 1; min-width: 0; }
.nginx-version-row strong { font-size: 14px; }
.nginx-version-row small { display: block; margin-top: 6px; color: var(--muted); overflow-wrap: anywhere; }
.nginx-version-actions { display: flex; gap: 6px; flex-wrap: wrap; }
.nginx-version-actions .el-button { margin: 0; }
@media (max-width: 640px) { .nginx-version-row { flex-wrap: wrap; }.nginx-version-actions { flex-basis: 100%; justify-content: flex-end; } }
</style>
<style>
.nginx-settings-dialog { max-width: calc(100vw - 24px); }
.nginx-settings-dialog .el-dialog__body { min-width: 0; }
</style>
