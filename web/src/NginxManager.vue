<script setup lang="ts">

import ConfigBrowser from './ConfigBrowser.vue'
import { logLevels, nginxLogRows, nginxColumns, requestRate, sampleProcess, type LogLevel, type ProcessSample } from "./serviceSamples";
import MetricStrip from './MetricStrip.vue'
import ServiceWindow from './ServiceWindow.vue'

import { computed, onBeforeUnmount, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";
import { formatPanelDateTime } from "./panelTime";
import NginxTuningManager from "./NginxTuningManager.vue";
import {boundNginxProgram,verifiedEngine,type EngineStatus} from "./wafEngineTargets";
type ServiceAction = "start" | "stop" | "restart";
const serviceActions: Record<ServiceAction, { label: string; impact: string; result: string }> = {
  start: { label: "启动", impact: "校验配置并启动网站入口。", result: "Nginx 已启动，工作进程正在监听。" },
  stop: { label: "停止", impact: "停止后，使用此 Nginx 入口的网站暂时无法访问。", result: "Nginx 已停止，原工作进程已退出。" },
  restart: { label: "重启", impact: "校验配置并重启网站入口，现有连接可能短暂中断。", result: "Nginx 已重启，新工作进程正在监听。" },
};
interface Runtime { id: string; family: string; version: string; binary: string; status: string; extensions?: string[] }
interface Inspection {
	selection_state?:string;
  selected_id: string; binary: string; version: string; service_state: string; main_pid: number;
  running_binary: string; selection_matches_process: boolean; config_path: string; config_content: string;
  config_sha256: string; config_check_ok: boolean; config_check_output: string; checked_at: string;
  reload_revision?: string;
  config_restricted?: boolean;
  service_revision?: string;
  service_actions?: ServiceAction[];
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
const memoryBlocked = computed(() => !info.value?.config_check_ok &&
  /^(?:无法核对可用内存|可用内存不足)，未启动 Nginx 配置校验/.test(info.value?.config_check_output ?? ""));
const reloading = ref(false);
const serviceAction = ref<ServiceAction>();
const serviceJob = ref("");
const changingService = computed(() => serviceAction.value !== undefined);
const tuningBusy = ref(false);
const serviceBusy = computed(() => reloading.value || changingService.value || tuningBusy.value);
const reloadMessage = ref<{ text: string; type: "success" | "warning" }>();
interface Diagnostics {
  connections?: { active: number; reading: number; writing: number; waiting: number; accepts: number; handled: number; requests: number };
  metrics: { tasks?: number; memory_bytes?: number; cpu_nanoseconds?: number };
  checked_at: string;
  sample_generation?: string;
  metrics_error?: string;
  journal?: string;
  log_error?: string;
  log_truncated?: boolean;
  error_log_path?: string;
  log_restricted?: boolean;
  error_log?: string;
  error_log_missing?: boolean;
  error_log_error?: string;
  error_log_truncated?: boolean;
}
const diagnostics = ref<Diagnostics>();
const diagnosticsError = ref("");
const diagnosticsLoading = ref(false);
let diagnosticsRequest = 0;
let loadTimer: ReturnType<typeof setTimeout> | undefined;
const diagnosticsTab = computed(() => tab.value === "load" || tab.value === "logs");
const loadAutoRefresh = ref(false);
const loadCPU = computed(() => history.value.at(-1)?.values[1] ?? undefined);
const shortVersion=computed(()=>info.value?.version.replace(/^nginx version: nginx\//i,''))
const history = ref<ProcessSample[]>([]);
const requestsPerSecond = ref<number | null>(null);
const pages=computed(()=>[
 ['status','服务','运行管理'],['versions','版本切换'],['load','负载状态'],
 ['config','配置文件','参数配置'],
 ...(info.value&&!info.value.config_restricted&&(!selected.value||selected.value===info.value.selected_id)?[['tuning','性能调整'] as const]:[]),
 ['logs','错误日志','日志排查']
] as const)
const logKeyword = ref("");
const logSources = computed(() => {
  const snapshot = diagnostics.value;
  if (!snapshot || snapshot.log_restricted) return { error: "", journal: "" };
  return {
    error: snapshot.error_log_error ? "" : snapshot.error_log || "",
    journal: snapshot.log_error ? "" : snapshot.journal || "",
  };
});
const logLevel = ref<LogLevel>("全部");
const classified = computed(() => ({
  error: nginxLogRows(logSources.value.error, logKeyword.value),
  journal: nginxLogRows(logSources.value.journal, logKeyword.value),
}));
const counts = computed(() => {
  const all = [...classified.value.error, ...classified.value.journal];
  return logLevels.map(level => ({level, count: level === "全部" ? all.length : all.filter(row => row.level === level).length}));
});
const filteredLogs = computed(() => {
  const show = (rows: ReturnType<typeof nginxLogRows>) => rows
    .filter(row => logLevel.value === "全部" || row.level === logLevel.value).map(row => row.line).join("\n");
  return { error: show(classified.value.error), journal: show(classified.value.journal) };
});

function downloadLog(source: keyof typeof logSources.value) {
  const text = filteredLogs.value[source];
  if (!open.value || tab.value !== "logs" || diagnosticsLoading.value || !text) return;
  const href = URL.createObjectURL(new Blob([text + "\n"], { type: "text/plain;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = href;
  link.download = source === "error" ? "nginx-error.log" : "nginx-service.log";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(href), 1000);
}


function scheduleLoadSample() {
  clearTimeout(loadTimer);
  if (open.value && tab.value === "load" && loadAutoRefresh.value && !diagnosticsLoading.value) {
    loadTimer = setTimeout(() => { if (document.hidden) scheduleLoadSample(); else void refreshDiagnostics(); }, 5000);
  }
}

async function refreshDiagnostics() {
  if (!open.value || !diagnosticsTab.value || diagnosticsLoading.value) return;
  clearTimeout(loadTimer);
  const current = ++diagnosticsRequest;
  const load = tab.value === "load";
  diagnosticsLoading.value = true;
  diagnosticsError.value = "";
  if (!load) diagnostics.value = undefined;
  try {
    const result = await props.api<Diagnostics>(load ? "/runtimes/nginx/diagnostics?scope=metrics" : "/runtimes/nginx/diagnostics");
    if (current === diagnosticsRequest) {
      if (load && (!result.metrics || !Number.isFinite(Date.parse(result.checked_at)))) throw Error("负载样本不完整");
      const prev = diagnostics.value;
      requestsPerSecond.value = load && prev && !prev.metrics_error && !result.metrics_error
        ? requestRate({ at: Date.parse(prev.checked_at), generation: prev.sample_generation, requests: prev.connections?.requests },
            Date.parse(result.checked_at), result.sample_generation, result.connections?.requests) : null;
      diagnostics.value = result;
      history.value = load && !result.metrics_error
        ? sampleProcess(history.value, result.checked_at, result.sample_generation, result.metrics,
          [result.connections?.active, result.connections?.reading, result.connections?.writing, result.connections?.waiting]) : [];
    }
  } catch (cause) {
    if (current === diagnosticsRequest) {
      diagnosticsError.value = (cause as Error).message;
      diagnostics.value = undefined;
      history.value = [];
      loadAutoRefresh.value = false;
    }
  } finally {
    if (current === diagnosticsRequest) {
      diagnosticsLoading.value = false;
      scheduleLoadSample();
    }
  }
}

function resetDiagnostics() {
  history.value=[];
  ++diagnosticsRequest;
  clearTimeout(loadTimer);
  diagnosticsLoading.value = false;
  diagnosticsError.value = "";
  diagnostics.value = undefined;
}

function metric(value: number | undefined, divisor = 1, suffix = "") {
  return value === undefined ? "未启用计数" : `${(value / divisor).toLocaleString("zh-CN", {maximumFractionDigits: 2})}${suffix}`;
}
watch([open, tab], () => {
  resetDiagnostics();
  logKeyword.value = "";
  logLevel.value = "全部";
  if (tab.value !== "load") loadAutoRefresh.value = false;
  if (open.value && diagnosticsTab.value) void refreshDiagnostics();
  else if (!open.value) loadAutoRefresh.value = false;
});
watch(loadAutoRefresh, scheduleLoadSample);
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
async function reloadService() {
  const previous = info.value;
  if (!open.value || loading.value || serviceBusy.value || !previous?.reload_revision) return;
  const revision = previous.reload_revision;
  const current = request;
  reloading.value = true;
  reloadMessage.value = undefined;
  try {
    const confirmed = await ElMessageBox.confirm("重新校验当前配置并平滑重载网站入口。正在处理的连接由旧工作进程继续处理。", "重载 Nginx 配置", {
      confirmButtonText: "校验并重载",
      cancelButtonText: "取消",
      type: "warning",
    }).catch(() => false);
    if (!confirmed || !open.value || current !== request) return;
    const result = await props.api<{ previous_revision: string; revision: string; main_pid: number }>(
      "/runtimes/nginx/reload", "POST", { expected_revision: revision },
    );
    if (!open.value || current !== request) return;
    if (result.previous_revision !== revision || result.revision === revision || !/^[a-f0-9]{64}$/.test(result.revision) || result.main_pid !== previous.main_pid) {
      throw new Error("Nginx 重载回执无法核对，请刷新服务状态");
    }
    reloadMessage.value = { text: "配置检查通过，新的 Nginx 工作进程已接管监听。", type: "success" };
    await refresh();
  } catch (cause) {
    if (!open.value || current !== request) return;
    reloadMessage.value = { text: (cause as Error).message, type: "warning" };
    await refresh();
  } finally {
    reloading.value = false;
  }
}

async function changeService(action: ServiceAction) {
  const current = request, previous = info.value, revision = previous?.service_revision;
  if (!open.value || loading.value || serviceBusy.value || !revision || !previous?.service_actions?.includes(action)) return;
  if (selected.value && selected.value !== previous.selected_id) return;
  const operation = serviceActions[action];
  serviceAction.value = action;
  serviceJob.value = "";
  reloadMessage.value = undefined;
  try {
    const confirmed = await ElMessageBox.confirm(operation.impact, `${operation.label} Nginx`, {
      confirmButtonText: operation.label,
      cancelButtonText: "取消",
      type: "warning",
    }).catch(() => false);
    if (!confirmed || !open.value || current !== request) return;
    const accepted = await props.api<{ job_id: string }>("/runtimes/nginx/service", "POST", {
      action,
      expected_revision: revision,
    });
    if (!open.value || current !== request) return;
    if (!/^[a-f0-9]{32}$/.test(accepted.job_id)) throw new Error("服务任务回执无法核对");
    serviceJob.value = accepted.job_id;
    const deadline = Date.now() + 190_000;
    while (Date.now() < deadline) {
      const job = await props.api<{ id: string; kind: string; state: string; error?: string }>(`/jobs/${accepted.job_id}`);
      if (!open.value || current !== request) return;
      if (job.id !== accepted.job_id || job.kind !== "control_nginx") throw new Error("服务任务身份无法核对");
      if (job.state === "succeeded") {
        reloadMessage.value = { text: operation.result, type: "success" };
        await refresh();
        return;
      }
      if (job.state !== "queued" && job.state !== "running") {
        throw new Error(job.error || "服务操作待核对，请查看任务中心");
      }
      await new Promise(resolve => setTimeout(resolve, 1000));
      if (!open.value || current !== request) return;
    }
    throw new Error("服务任务仍待核对，请查看任务中心");
  } catch (cause) {
    if (!open.value || current !== request) return;
    reloadMessage.value = { text: (cause as Error).message, type: "warning" };
    await refresh();
  } finally {
    serviceAction.value = undefined;
  }
}

async function inspect(id = "", initialTab: "status" | "versions" = "status") {
  if (serviceBusy.value) return;
  serviceJob.value = "";
  reloadMessage.value = undefined;
  selected.value = id;
  tab.value = initialTab;
  open.value = true;
  await refresh();
}
async function openReload() {
  if (serviceBusy.value) return;
  await inspect();
  await reloadService();
}
function close() { ++request; loading.value = false; resetDiagnostics(); }
watch(pages,items=>{if(!loading.value&&!items.some(x=>x[0]===tab.value))tab.value='status'})
watch(() => props.activeNginx, () => { if (open.value && !serviceBusy.value) void refresh(); });
onBeforeUnmount(() => { open.value = false; close(); });
defineExpose({ inspect, openReload });
</script>

<template>
  <el-dialog v-model="open" title="Nginx · 设置" width="880px" class="stack-console nginx-settings-dialog app-management-surface" :close-on-click-modal="false" :close-on-press-escape="!serviceBusy || !!serviceJob" :show-close="!serviceBusy || !!serviceJob" @closed="close">
    <ServiceWindow family="nginx" name="Nginx" :version="shortVersion" :tab="tab" :items="pages" @select="tab=$event" :locked="serviceBusy"
     :status="info?stateLabels[info.service_state]:'核对中'" :healthy="info?.service_state==='active' && info.selection_matches_process">
      <template #tools>
        <el-button v-if="tab==='status'" @click="open=false;emit('sites')">网站管理</el-button>
        <el-button :disabled="serviceBusy" :loading="diagnosticsTab ? diagnosticsLoading : loading" @click="diagnosticsTab ? refreshDiagnostics() : refresh()">{{ tab === 'config' ? '重新校验配置' : tab === 'logs' ? '刷新日志' : tab === 'load' ? '刷新负载' : '刷新状态' }}</el-button>
      </template>
    <el-alert v-if="diagnosticsTab ? diagnosticsError : error" :title="diagnosticsTab ? diagnosticsError : error" type="error" :closable="false" />
    <el-tabs v-model="tab">
      <el-tab-pane label="服务状态" name="status">
        <el-alert v-if="reloadMessage" :title="reloadMessage.text" :type="reloadMessage.type" :closable="false" />
        <p v-if="serviceJob && (changingService || reloadMessage?.type === 'warning')" role="status" class="nginx-settings-help">任务编号 {{ serviceJob }}</p>
        <div v-loading="loading" class="nginx-status-body">
          <template v-if="info">
            <el-alert v-if="!info.selection_matches_process||info.service_state!=='active'" :title="stateLabels[info.service_state] || info.service_state" :type="info.service_state === 'active' && info.selection_matches_process ? 'success' : 'warning'" :closable="false" />
            <div class="svc-kpis">
              <button @click="tab='versions'">全机网站入口<strong>{{shortVersion}}</strong></button>
              <button @click="tab='load'">主进程 PID<strong>{{info.main_pid||'未运行'}}</strong></button>
              <button @click="tab='config'">配置检查<strong>{{info.config_restricted?'权限受限':info.config_check_ok?'通过':memoryBlocked?'未执行':'未通过'}}</strong></button>
              <button @click="tab='versions'">可用版本<strong>{{versions.filter(v=>['installed','verified_base'].includes(v.status)).length}} 个</strong></button>
            </div>
            <div v-if="!selected || selected === info.selected_id" class="nginx-service-actions svc-actions">
              <el-button v-for="action in info.service_actions || []" :key="action"
                :disabled="loading || serviceBusy" :loading="serviceAction === action"
                :type="action === 'stop' ? 'danger' : 'primary'" plain
                @click="changeService(action)">{{ serviceActions[action].label }}</el-button>
              <el-button v-if="info.reload_revision" :disabled="loading || serviceBusy" :loading="reloading" @click="reloadService">重载配置</el-button>
            </div>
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
          <el-alert v-if="info?.config_restricted" title="全机配置文件限完整主机管理员查看" type="info" :closable="false" />
          <template v-else-if="info">
            <el-alert v-if="memoryBlocked" :title="info.config_check_output" type="warning" :closable="false" />
            <el-alert v-else :title="info.config_check_ok ? '当前配置检查通过' : '当前配置检查失败'" :type="info.config_check_ok ? 'success' : 'error'" :closable="false" />
            <p class="nginx-config-path">{{ info.config_path }}</p>
            <ConfigBrowser class="nginx-config-code-reader" :content="info.config_content" name="nginx.conf" search-label="查找配置指令" download="nginx.conf"/>
            <div class="svc-tools"><el-button v-if="!selected || selected===info.selected_id" type="primary" @click="tab='tuning'">调整工作进程与连接数</el-button>
            <el-button v-if="info.reload_revision && (!selected || selected===info.selected_id)" :disabled="serviceBusy||!info.config_check_ok" @click="reloadService">重载配置</el-button></div>
            <details><summary>配置检查输出与摘要</summary><pre class="nginx-config-code">{{ info.config_check_output }}
SHA-256: {{ info.config_sha256 }}</pre></details>
            <p class="nginx-settings-help">主配置中的工作进程和连接数可在性能调整中编辑、校验并重载。域名、反向代理和 SSL 在网站设置中管理。</p>
            <el-button @click="open = false; emit('sites')">管理网站配置</el-button>
          </template>
        </div>
      </el-tab-pane>
      <el-tab-pane label="版本切换" name="versions">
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
        <el-checkbox v-model="loadAutoRefresh">每 5 秒更新负载</el-checkbox>
        <MetricStrip title="Nginx" :samples="history" :columns="nginxColumns"/>
        <section v-loading="diagnosticsLoading && !diagnostics" class="nginx-status-body">
          <template v-if="diagnostics">
            <el-alert v-if="diagnostics.metrics_error" :title="diagnostics.metrics_error" type="warning" :closable="false" />
            <p v-else-if="diagnostics.connections" class="svc-tip">全机连接数包含本次状态查询。读取、写入、等待分别对应 Reading、Writing、Waiting。</p>
            <p v-else-if="info && !info.config_restricted && (!selected || selected === info.selected_id)" class="svc-tip">
              未取得连接计数。<el-button link type="primary" @click="tab='tuning'">检查本机连接采集</el-button>
            </p>
            <p v-else class="svc-tip">全机连接计数不可用或权限受限。</p>
            <dl v-if="!diagnostics.metrics_error" class="nginx-status-grid">
              <template v-if="diagnostics.connections">
                <dt>累计接受连接</dt><dd>{{ metric(diagnostics.connections.accepts) }}</dd>
                <dt>累计处理连接</dt><dd>{{ metric(diagnostics.connections.handled) }}</dd>
                <dt>每秒请求</dt><dd>{{ requestsPerSecond === null ? '等待同次启动的两次采样' : metric(requestsPerSecond, 1, ' 次/秒') }}</dd>
                <dt>累计请求</dt><dd>{{ metric(diagnostics.connections.requests) }}</dd>
              </template>
              <dt>服务任务数</dt><dd>{{ metric(diagnostics.metrics.tasks) }}</dd>
              <dt>当前入口</dt><dd>{{ info?.selection_matches_process ? shortVersion : "待核对" }}</dd>
              <dt>CPU 使用率</dt><dd>{{ loadCPU === undefined ? '等待同次启动的两次采样' : metric(loadCPU, 1, '%') + '（单核为 100%）' }}</dd>
              <dt>累计 CPU 时间</dt><dd>{{ metric(diagnostics.metrics.cpu_nanoseconds, 1e9, ' 秒') }}</dd>
              <dt>采样时间</dt><dd>{{ formatPanelDateTime(diagnostics.checked_at) }}</dd>
            </dl>
          </template>
        </section>
      </el-tab-pane>
      <el-tab-pane v-if="info && !info.config_restricted && (!selected || selected === info.selected_id)" label="性能调整" name="tuning">
        <NginxTuningManager v-if="open && tab === 'tuning'" :api="api" @saved="refresh()" @busy="tuningBusy = $event" />
      </el-tab-pane>
      <el-tab-pane label="错误日志" name="logs" lazy>
        <section v-loading="diagnosticsLoading" class="nginx-status-body">
          <el-alert v-if="diagnostics?.log_restricted" title="全机错误日志限完整主机管理员查看" type="info" :closable="false" />
          <template v-else-if="diagnostics">
            <nav class="svc-filter" aria-label="Nginx 日志级别">
              <button v-for="item in counts" type="button" :key="item.level" :aria-pressed="logLevel===item.level" @click="logLevel=item.level">
                {{item.level}} {{item.count}}
              </button>
            </nav>
            <div class="nginx-log-toolbar">
              <el-input v-model="logKeyword" aria-label="筛选 Nginx 日志" placeholder="按关键字筛选已读取的日志" maxlength="160" clearable />
              <el-button v-if="logKeyword || logLevel!=='全部'" link @click="logKeyword='';logLevel='全部'">清除筛选</el-button>
            </div>
            <div class="nginx-log-toolbar">
              <h4>标准错误日志</h4>
              <el-button v-if="logSources.error" size="small" :disabled="!filteredLogs.error" @click="downloadLog('error')">下载错误日志</el-button>
            </div>
            <p class="nginx-settings-help">按日志头的级别标记分类，无标记的服务日志归入「其他」。下载仅含筛选结果。</p>
            <p class="nginx-settings-help"><code>{{ diagnostics.error_log_path }}</code></p>
            <el-alert v-if="diagnostics.error_log_error" :title="diagnostics.error_log_error" type="warning" :closable="false" />
            <pre v-else-if="filteredLogs.error" class="nginx-config-code">{{ filteredLogs.error }}</pre>
            <el-empty v-else :description="logSources.error ? '错误日志没有匹配项' : diagnostics.error_log_missing ? '标准错误日志文件不存在' : '当前错误日志为空'" :image-size="52" />
            <p v-if="diagnostics.error_log_truncated" class="nginx-settings-help">已显示文件末尾的日志。</p>
            <div class="nginx-log-toolbar">
              <h4>服务日志</h4>
              <el-button v-if="logSources.journal" size="small" :disabled="!filteredLogs.journal" @click="downloadLog('journal')">下载服务日志</el-button>
            </div>
            <p class="nginx-settings-help">Nginx systemd 服务最近 200 条警告及更高等级事件。各站请求错误可从「网站」查看。</p>
            <el-alert v-if="diagnostics.log_error" :title="diagnostics.log_error" type="warning" :closable="false" />
            <template v-else>
              <pre v-if="filteredLogs.journal" class="nginx-config-code">{{ filteredLogs.journal }}</pre>
              <el-empty v-else :description="logSources.journal ? '服务日志没有匹配项' : '服务日志没有可显示的警告或错误'" :image-size="52" />
              <p v-if="diagnostics.log_truncated" class="nginx-settings-help">日志超过显示容量，仅显示本次查询读到的部分记录。</p>
            </template>
          </template>
        </section>
      </el-tab-pane>
    </el-tabs>
    </ServiceWindow>
  </el-dialog>
</template>

<style scoped>
.nginx-log-toolbar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
.nginx-log-toolbar :deep(.el-input) { max-width: 24rem; }
.nginx-settings-toolbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; color: var(--muted); }
.nginx-status-body { min-height: 180px; }
.nginx-service-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.nginx-service-actions .el-button { margin: 0; }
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
