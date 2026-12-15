<script setup lang="ts">
import FpmPerformance from "./FpmPerformance.vue"
import MetricStrip from "./MetricStrip.vue";
import { fpmColumns, phpColumns, sampleProcess, type ProcessSample } from "./serviceSamples";
import ServiceWindow from './ServiceWindow.vue'

import { Download, Setting, Delete } from "@element-plus/icons-vue";
import ConfigBrowser from "./ConfigBrowser.vue";
import PHPSessionPolicy from "./PHPSessionPolicy.vue";
import PHPRequestDefaults from "./PHPRequestDefaults.vue";
import PHPRuntimeINISettings from "./PHPRuntimeINISettings.vue";
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";
import { ElMessage, ElMessageBox } from "element-plus";
interface Extension {
  extension: { id: string; name: string; version: string; sha256: string };
  release_id: string;
  status: string;
  error?: string;
  manifest?: {
    abi: { architecture: string; extension_build: string };
    module_sha256: string;
  };
}
interface PoolDiagnostics {
  site_id: string;
  release_id: string;
  instance_id?: string;
  service_invocation?: string;
  state: "running" | "failed" | "stopped" | "unknown";
  sampled_at: string;
  metrics: {
    status_enabled?: boolean;
    fpm?: { idle: number; active: number; total: number; accepted: number; slow: number; peak_active: number; peak_queue?: number; max_children_reached: number; started_at: number };
    listen_queue?: number; listen_queue_len?: number; workers?: number; tasks?: number; memory_bytes?: number; cpu_nanoseconds?: number };
  journal?: string;
  journal_state: "ready" | "restricted" | "unavailable";
  log_truncated?: boolean;
  slow_log?: string;
  slow_log_state?: "ready" | "disabled" | "restricted" | "unavailable";
  slow_log_seconds?: number;
  slow_log_truncated?: boolean;
  fpm_config?: string;
  fpm_config_state?: "ready" | "differs" | "restricted" | "unavailable";
}
const poolStates = { running: "运行中", failed: "启动失败", stopped: "已停止", unknown: "未能确认" };
interface PHPSite {
  id: string;
  name: string;
  domain: string;
  php_version_id?: string;
  settings?: {
    mode?: string;
    web_server?: "nginx" | "apache";
    load_balance_domain?: string;
    php?: {
      process_manager?: "ondemand" | "dynamic";
      dynamic_spare?: { start_servers: number; min_spare_servers: number; max_spare_servers: number };
      max_children: number;
      max_requests: number;
      memory_mb: number;
      max_execution_seconds?: number;
      upload_mb?: number;
      post_mb?: number;
      sync_nginx_upload_limit?: boolean;
      block_process_functions?: boolean;
      disabled_functions?: string[];
      session_gc_lifetime_seconds?: number;
      redis_session_instance?: string;
      session_cookies?: { http_only?: string; secure?: string; strict_mode?: string; same_site?: string };
      max_input_time_seconds?: number;
      max_input_variables?: number;
      max_file_uploads?: number;
    } | null;
  };
}
function hasPool(site: PHPSite) {
  return !site.settings?.mode || site.settings.mode === "files";
}
const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  onJob: (id: string) => Promise<void>;
  busy: (id: string) => boolean;
  installed: { id: string; version: string; binary: string; status: string; family: string }[];
  available?: { id: string; version: string; series: string }[];
  installBlocked?: boolean;
  sites: PHPSite[];
  canEditSite: boolean;
  canReadConfiguration?: boolean;
}>();
const emit = defineEmits<{ site: [id: string]; installVersion: [id: string]; retire: [id: string] }>();
const extensionDescriptions: Record<string, string> = {
  imagick:"图片缩放、格式转换与处理。",memcached:"分布式对象缓存客户端。",swoole:"异步网络与协程支持。",mongodb:"MongoDB 数据库驱动。",zip:"ZIP 归档读写。",opcache:"缓存脚本编译结果。",igbinary:"二进制序列化支持。",
  curl:"通过 HTTP 等协议访问远程服务。",pdo:"统一的数据库访问接口。",pdo_mysql:"PDO 的 MySQL 驱动。",mysqli:"MySQL 客户端接口。",openssl:"证书、签名与加密支持。",fileinfo:"识别文件类型。",gd:"图像处理。",mbstring:"多字节字符处理。",intl:"国际化和本地化支持。",json:"JSON 编码与解码。",exif:"解析图片元信息。",bcmath:"任意精度的数学运算。",soap:"SOAP 协议支持。",sockets:"套接字通信。",zlib:"数据压缩和解压。",dom:"XML 及 HTML 文档处理。",
  redis: "从 PHP 应用连接独立 Redis 服务。",
  apcu: "在本站 PHP-FPM 进程中缓存应用数据。",
};
let request = 0;
const poolTabs = [
  { name: "diagnostics", label: "负载状态", scope: "metrics" },
  { name: "fpm-config", label: "FPM 配置文件", scope: "config" },
  { name: "service-log", label: "服务日志", scope: "service" },
  { name: "slow-log", label: "慢请求日志", scope: "slow" },
] as const;
type PoolTab = (typeof poolTabs)[number]["name"];
const parameterTabs = [
  { name: "upload-limits", label: "上传限制" },
  { name: "execution-limit", label: "超时限制" },
  { name: "disabled-functions", label: "禁用函数" },
  { name: "session", label: "会话配置" },
] as const;
type ParameterTab = (typeof parameterTabs)[number]["name"];
const tuningBusy=ref(false)
const tab = ref<"tuning"|"overview" | "versions" | "extensions" | "sites" | "information" | "runtime-configuration" | ParameterTab | PoolTab>("extensions");
const visible = ref(false),
  release = ref(""),
  loading = ref(false),
  submitting = ref(false),
  error = ref(""),
  rows = ref<Extension[]>([]);
const extensionQuery=ref(''),extensionState=ref('all')
const catalogExtensions=computed<Extension[]>(()=>{
 const names=new Set(rows.value.map(x=>x.extension.name.toLowerCase()))
 const compiled:Extension[]=[]
 for(const name of [...information.value?.php_modules||[],...information.value?.zend_modules||[]]){
  if(names.has(name.toLowerCase()))continue
  names.add(name.toLowerCase())
  compiled.push({release_id:release.value,status:'compiled',extension:{id:'builtin:'+name,name,version:'PHP 内置',sha256:''}})
 }
 return [...rows.value,...compiled]
})
const visibleExtensions=computed(()=>catalogExtensions.value.filter(row=>{

 const term=extensionQuery.value.trim().toLowerCase()
 return (row.extension.name+' '+row.extension.id+' '+row.extension.version).toLowerCase().includes(term) &&
 (extensionState.value==='all'||(extensionState.value==='available'?row.status==='not_installed':row.status===extensionState.value))
}))
const runtime = computed(() => props.installed.find(item => item.family === "php" && item.id === release.value));
const versions = computed(() => props.installed.filter(item => item.family === "php" && item.version.startsWith("8.") &&
  (item.status === "installed" || item.status === "verified_base")));
const versionRows = computed(() => {
  const rows = versions.value.map(item => ({
    id: item.id, version: item.version, installed: true,
    siteCount: props.sites.filter(site => site.php_version_id === item.id && hasPool(site)).length,
  }));
  const available = new Map<string, { id: string; version: string; series: string }>();
  for (const item of props.available ?? []) {
    if (!/^8\.[2-5]$/.test(item.series) || rows.some(row => row.id === item.id)) continue;
    const prior = available.get(item.series);
    if (!prior || item.version.localeCompare(prior.version, "en", { numeric: true }) > 0) available.set(item.series, item);
  }
  for (const item of available.values()) {
    if (!rows.some(row => row.version.localeCompare(item.version, "en", { numeric: true }) >= 0 &&
        row.version.startsWith(item.series + "."))) rows.push({ id: item.id, version: item.version, installed: false, siteCount: 0 });
  }
  return rows.sort((a, b) => b.version.localeCompare(a.version, "en", { numeric: true }));
});
const phpPages = computed(()=>[
 ['overview','服务','运行管理'],['extensions','安装扩展'],['versions','版本管理'],['sites','网站与参数'],['information','PHP 信息'],
 ...(props.canReadConfiguration?[['runtime-configuration','配置修改','参数配置'] as const]:[]),
 ['upload-limits','上传限制'],['execution-limit','超时限制'],['disabled-functions','禁用函数'],['session','会话配置'],
 ['fpm-config','FPM 配置文件'],...(props.canEditSite?[['tuning','性能调整'] as const]:[]),['diagnostics','负载状态','监控日志'],['service-log','服务日志'],['slow-log','慢请求日志']
] as const)
function selectPage(id:string){
 const page=phpPages.value.find(x=>x[0]===id)
 if(page)tab.value=page[0]
}
const moduleFilter=ref("")
const modules=computed(()=>information.value?.php_modules.filter(x=>x.toLowerCase().includes(moduleFilter.value.trim().toLowerCase()))||[])
const sites = computed(() => props.sites.filter(site => site.php_version_id === release.value));
const poolSites = computed(() => sites.value.filter(hasPool));
const poolSiteID = ref("");
const selectedPool = computed(() => poolSites.value.find(site => site.id === poolSiteID.value));
const poolReport = ref<PoolDiagnostics>();
const poolLoading = ref(false);
const poolError = ref("");
const logKeyword = ref("");
let poolRequest = 0;
interface RuntimeInformation {
  release_id: string;
  version: string;
  architecture: "amd64" | "arm64";
  sapi: "fpm-fcgi";
  thread_safety?: "NTS" | "ZTS";
  php_modules: string[];
  zend_modules: string[];
  observed_at: string;
}
const information = ref<RuntimeInformation>();
const infoLoading = ref(false), infoError = ref("");
let infoRequest = 0;
const informationOpen = computed(() => visible.value && ["overview","information","extensions"].includes(tab.value));
async function refreshInformation() {
  const current = ++infoRequest, id = release.value;
  information.value = undefined;
  infoLoading.value = false;
  infoError.value = "";
  if (!informationOpen.value || !runtime.value) return;
  infoLoading.value = true;
  try {
    const out = await props.api<RuntimeInformation>(`/php/runtime/${id}/information`);
    if (current !== infoRequest) return;
    if (out.release_id !== id || out.version !== runtime.value?.version || out.sapi !== "fpm-fcgi" ||
        ![out.php_modules,out.zend_modules].every(list => Array.isArray(list) && list.every(item => typeof item === "string"))) {
      throw new Error("返回的程序信息与所选 PHP 版本不一致");
    }
    information.value = out;
  } catch (cause) {
    if (current === infoRequest) infoError.value = cause instanceof Error ? cause.message : "读取 PHP-FPM 信息失败";
  } finally {
    if (current === infoRequest) infoLoading.value = false;
  }
}
watch([informationOpen, release], () => { void refreshInformation(); });
interface RuntimeConfiguration {
  release_id: string;
  path: string;
  content: string;
  sha256: string;
}
const configuration = ref<RuntimeConfiguration>();
const configurationLoading = ref(false), configurationError = ref("");
const configurationOpen = computed(() => visible.value && props.canReadConfiguration && tab.value === "runtime-configuration");
let configurationRequest = 0;
async function refreshConfiguration() {
  const current = ++configurationRequest, id = release.value;
  configuration.value = undefined;
  configurationLoading.value = false;
  configurationError.value = "";
  if (!configurationOpen.value || !runtime.value) return;
  configurationLoading.value = true;
  try {
    const out = await props.api<RuntimeConfiguration>(`/php/runtime/${id}/configuration`);
    if (current !== configurationRequest) return;
    if (out.release_id !== id || out.path !== `/opt/panel/runtimes/php/${runtime.value?.version}/etc/php.ini` ||
        typeof out.content !== "string" || !out.content || !/^[a-f0-9]{64}$/.test(out.sha256)) {
      throw new Error("基础配置与所选 PHP 版本不一致");
    }
    configuration.value = out;
  } catch (cause) {
    if (current === configurationRequest) configurationError.value = cause instanceof Error ? cause.message : "读取 PHP 基础配置失败";
  } finally {
    if (current === configurationRequest) configurationLoading.value = false;
  }
}
watch([configurationOpen, release], () => { void refreshConfiguration(); });
function downloadConfiguration() {
  const out = configuration.value;
  if (configurationOpen.value && out?.release_id === release.value) {
    downloadPoolText(out.content, `${out.release_id}-php.ini`);
  }
}
const poolView = computed(() => visible.value ? poolTabs.find(entry => entry.name === (tab.value==="overview"?"diagnostics":tab.value)) : undefined);
const poolDiagnosisOpen = computed(() => poolView.value !== undefined);
const currentPoolReport = computed(() => {
  const report = poolReport.value;
  if (poolDiagnosisOpen.value && report?.site_id === poolSiteID.value && report.release_id === release.value &&
      poolSites.value.some(site => site.id === report.site_id)) return report;
});
const poolLogs = computed(() => {
  const report = currentPoolReport.value;
  const service = report?.journal_state === "ready" ? report.journal || "" : "";
  const slow = report?.slow_log_state === "ready" || report?.slow_log_state === "disabled" ? report.slow_log || "" : "";
  return { service, slow };
});
const filteredPoolLogs = computed(() => {
  const keyword = logKeyword.value.trim().toLowerCase();
  const { service, slow } = poolLogs.value;
  if (!keyword) return poolLogs.value;
  const matching = (record: string) => record.toLowerCase().includes(keyword);
  const lines = service.match(/[^\n]*\n|[^\n]+$/g) || [];
  // The native FPM header starts each stack. Keep the script path and frames together.
  const traces = slow.split(/(?=^\[\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2}\] pool )/m);
  return { service: lines.filter(matching).join(""), slow: traces.filter(matching).join("") };
});
watch([poolView, poolSiteID, release], () => { logKeyword.value = ""; });

function downloadPoolLog(kind: keyof typeof poolLogs.value) {
  const report = currentPoolReport.value;
  const text = filteredPoolLogs.value[kind];
  if (!report || !text || poolView.value?.scope !== kind) return;
  downloadPoolText(text, `${report.release_id}-${report.site_id}-${kind}.log`);
}

function downloadFPMConfig() {
  const report = currentPoolReport.value;
  if (poolView.value?.scope !== "config" || report?.fpm_config_state !== "ready" || !report.fpm_config) return;
  downloadPoolText(report.fpm_config, `${report.release_id}-${report.site_id}-fpm.conf`);
}

function downloadPoolText(text: string, filename: string) {
  const href = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = href;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(href), 1000);
}

const poolSamples = ref<ProcessSample[]>([]);
const queuePeak = computed(() => {
  const depths = poolSamples.value.map(row => row.values[3]).filter(v => v !== null);
  return depths.length ? Math.max(...depths) : undefined;
});
const autoPool = ref(false);
let poolTimer: ReturnType<typeof setInterval> | undefined;
watch([tab, release, poolSiteID, visible], () => {
  clearInterval(poolTimer);
  autoPool.value = false;
  poolSamples.value = [];
}, { flush: "sync" });
watch(autoPool, enabled => {
  clearInterval(poolTimer);
  if (enabled && tab.value === "diagnostics" && visible.value) {
    poolTimer = setInterval(() => {
      if (!document.hidden && !poolLoading.value && !restartingPool.value) void refreshPool();
    }, 5000);
  }
});
async function refreshPool() {
  const current = ++poolRequest;
  if (!autoPool.value || poolReport.value?.site_id !== poolSiteID.value) poolReport.value = undefined;
  poolError.value = "";
  poolLoading.value = false;
  const id = poolSiteID.value, expectedRelease = release.value;
  const view = poolView.value;
  if (!view || !poolSites.value.some(site => site.id === id)) return;
  poolLoading.value = true;
  try {
    const report = await props.api<PoolDiagnostics>(`/sites/${id}/php/diagnostics?scope=${view.scope}`);
    if (current !== poolRequest) return;
    if (report.site_id !== id || report.release_id !== expectedRelease) throw new Error("PHP-FPM 结果与所选站点或版本不一致");
    if (!report.metrics || !Number.isFinite(Date.parse(report.sampled_at))) throw new Error("站点采样数据不完整");
    poolReport.value = report;
    if (tab.value === "diagnostics") {
      const generation = serviceInvocationValid(report.service_invocation) ? report.service_invocation : undefined;
      const m = report.metrics, fpm = m.fpm;
      const extra = [m.listen_queue, m.workers];
      if (m.status_enabled) extra.push(fpm?.idle, fpm?.active, fpm?.accepted, report.slow_log_seconds ? fpm?.slow : undefined);
      poolSamples.value = report.state === "running" ? sampleProcess(poolSamples.value, report.sampled_at, generation, m, extra) : [];
    }
  } catch (cause) {
    if (current === poolRequest) {
      poolError.value = (cause as Error).message;
      poolReport.value = undefined;
      poolSamples.value = [];
      autoPool.value = false;
    }
  } finally {
    if (current === poolRequest) poolLoading.value = false;
  }
}

watch([tab, poolView, release, () => poolSites.value.map(site => site.id).join(",")], () => {
  if (!poolSites.value.some(site => site.id === poolSiteID.value)) poolSiteID.value = poolSites.value[0]?.id || "";
  void refreshPool();
});

const restartingPool = ref(false);
const serviceInvocationValid = (id: string | undefined): id is string =>
  typeof id === "string" && /^[a-f0-9]{32}$/.test(id) && id !== "0".repeat(32);
const canRestartPool = computed(() => {
  const report = currentPoolReport.value;
  return props.canReadConfiguration && poolView.value?.scope === "metrics" && report?.state === "running" &&
    serviceInvocationValid(report.service_invocation) && !!report.instance_id;
});
async function restartPool() {
  const report = currentPoolReport.value;
  const site = poolSites.value.find(item => item.id === report?.site_id);
  const invocation = report?.service_invocation;
  if (!report || !site || !serviceInvocationValid(invocation) || !canRestartPool.value || restartingPool.value) return;
  restartingPool.value = true;
  try {
    await ElMessageBox.confirm(`重启「${site.name}」的 PHP-FPM 可能短暂影响本站请求。`, "重启站点 PHP-FPM", {
      type: "warning", confirmButtonText: "重启 PHP-FPM", cancelButtonText: "取消",
    });
  } catch {
    restartingPool.value = false;
    return;
  }
  try {
    if (currentPoolReport.value !== report || !canRestartPool.value) return;
    const result = await props.api<{ instance_id: string; invocation: string }>(`/sites/${site.id}/php/restart`, "POST", {
      expected_invocation: invocation,
    });
    if (result.instance_id !== report.instance_id || !serviceInvocationValid(result.invocation) || result.invocation === invocation) {
      throw new Error("重启回执无法核对，请重新核对站点 PHP-FPM");
    }
    ElMessage.success(`「${site.name}」的新 PHP-FPM 进程已开始接收连接`);
    if (currentPoolReport.value === report) await refreshPool();
  } catch (cause) {
    if (currentPoolReport.value === report) {
      poolReport.value = undefined;
      poolError.value = cause instanceof Error ? cause.message : "无法确认 PHP-FPM 重启结果";
    }
  } finally {
    restartingPool.value = false;
  }
}

function openPoolDiagnostics(site: PHPSite) {
  if (!poolSites.value.some(item => item.id === site.id)) return;
  poolSiteID.value = site.id;
  tab.value = "diagnostics";
}
function openSiteParameters(id: string) {
  if (!props.canEditSite || !poolSites.value.some(site => site.id === id)) return;
  visible.value = false;
  emit("site", id);
}

function selectPool(id: string) {
  if (!poolSites.value.some(site => site.id === id) || id === poolSiteID.value) return;
  poolSiteID.value = id;
  void refreshPool();
}

function inputTimeLabel(value?: number) {
  if (value === undefined) return "运行时默认";
  if (value === -1) return "沿用脚本执行上限";
  if (value === 0) return "不限";
  return `${value} 秒`;
}

function poolMetric(value: number | undefined, scale = 1, suffix = "") {
  return value === undefined ? "未采集" : `${(value / scale).toLocaleString("zh-CN", { maximumFractionDigits: 2 })}${suffix}`;
}

function close() {
  clearInterval(poolTimer);
  autoPool.value = false;
  poolSamples.value = [];
  extensionQuery.value="";extensionState.value="all";
  ++infoRequest;
  information.value = undefined;
  infoLoading.value = false;
  ++request;
  ++poolRequest;
  logKeyword.value = "";
  poolReport.value = undefined;
  poolLoading.value = false;
  rows.value = [];
  loading.value = submitting.value = false;
}
onBeforeUnmount(close);
async function refresh() {
  const current = ++request;
  loading.value = true;
  error.value = "";
  rows.value = [];
  try {
    const result = await props.api<Extension[]>(`/php/extensions/${release.value}`);
    if (current === request) rows.value = result;
  } catch (e) {
    if (current === request) error.value = (e as Error).message;
  } finally {
    if (current === request) loading.value = false;
  }
}
async function savedPool(id:string){
 visible.value=false
 try{await props.onJob(id)}catch{ElMessage.warning('已提交站点设置任务，请从任务列表核对。')}
}
async function inspect(id: string, initialTab: "overview" | "versions" | "extensions" = "extensions") {
  close();
  release.value = id;
  tab.value = initialTab==="extensions"?"extensions":"overview";
  moduleFilter.value=""
  poolSiteID.value=""
  visible.value = true;
  await refresh();
}
function changeRelease(id: string) {
  if (submitting.value || id === release.value || !versions.value.some(item => item.id === id)) return;
  release.value = id;
  extensionQuery.value="";extensionState.value="all";moduleFilter.value=""
  void refresh();
}
async function install(extension: string) {
  const current = request;
  submitting.value = true;
  error.value = "";
  try {
    const job = await props.api<{ job_id: string }>(
      `/php/extensions/${release.value}/install`, "POST", { extension_id: extension },
    );
    if (current !== request) return;
    visible.value = false;
    ElMessage.success("扩展安装任务已提交");
    await props.onJob(job.job_id);
  } catch (e) {
    if (current === request) error.value = (e as Error).message;
  } finally {
    if (current === request) submitting.value = false;
  }
}
defineExpose({ inspect });
</script>
<template>
  <el-dialog v-model="visible" title="PHP 管理" class="php-extension-dialog stack-console app-management-surface" append-to-body :close-on-click-modal="false" :close-on-press-escape="!tuningBusy" :show-close="!tuningBusy" @close="close">
    <ServiceWindow family="php" name="PHP" :version="runtime?.version" :tab="tab" :items="phpPages" @select="selectPage" :locked="submitting||restartingPool||tuningBusy"
        :status="currentPoolReport ? poolStates[currentPoolReport.state] : undefined" :healthy="currentPoolReport?.state==='running'">
      <template #tools>
       <el-select :model-value="release" :disabled="submitting||loading||restartingPool||tuningBusy" aria-label="切换管理的 PHP 版本" @change="changeRelease">
         <el-option v-for="v in versions" :key="v.id" :value="v.id" :label="'PHP '+v.version"/>
       </el-select>
       <el-button v-if="poolDiagnosisOpen||tab==='extensions'||tab==='information'" :loading="poolDiagnosisOpen?poolLoading:tab==='information'?infoLoading:loading" :disabled="submitting||restartingPool" @click="poolDiagnosisOpen?refreshPool():tab==='information'?refreshInformation():refresh()">{{poolDiagnosisOpen?'刷新状态':tab==='information'?'刷新信息':'刷新扩展'}}</el-button>
      </template>
    <el-tabs v-model="tab" class="php-runtime-tabs">
      <el-tab-pane label="版本管理" name="versions">
        <section class="software-manager-panel" aria-label="PHP 版本">
          <h3>PHP 版本</h3>
          <div class="software-manager-table-wrap" tabindex="0">
            <table class="software-data-table">
              <thead><tr><th scope="col">版本</th><th scope="col">安装状态</th><th scope="col">站点 / 服务</th><th scope="col">操作</th></tr></thead>
              <tbody>
                <tr v-for="row in versionRows" :key="row.id">
                  <th scope="row"><code class="software-version">{{ row.version }}</code></th>
                  <td><span class="software-state" :class="{ 'is-installed': row.installed }">{{ row.installed ? '已安装' : '未安装' }}</span></td>
                  <td>{{ row.installed ? `${row.siteCount} 个站点` : '—' }}</td>
                  <td>
                    <el-button v-if="row.installed" size="small" :icon="Setting" :disabled="submitting"
                      @click="changeRelease(row.id); tab = 'overview'">设置</el-button>
                    <el-button v-else size="small" type="primary" :icon="Download" :disabled="installBlocked || busy(row.id)"
                      @click="emit('installVersion', row.id)">安装</el-button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <p class="php-version-guidance">各版本可并行安装。网站的 PHP 版本与 FPM 服务在各自的网站设置中管理。</p>
        </section>
      </el-tab-pane>
      <el-tab-pane v-if="canEditSite" label="性能调整" name="tuning" lazy>
        <FpmPerformance :can-manage-logs="canReadConfiguration" v-if="tab==='tuning' && visible" :sites="poolSites" :site="poolSiteID" :release="release" :api="api" @choose="selectPool" @busy="tuningBusy=$event" @submitted="savedPool"/>
      </el-tab-pane>
      <el-tab-pane label="运行环境" name="overview">
        <div class="svc-kpis">
         <button @click="tab='sites'">关联网站<strong>{{sites.length}} 个</strong></button>
         <button @click="tab='extensions'">独立扩展<strong>{{loading||error?'—':rows.filter(r=>r.status==='installed').length}}</strong></button>
         <button @click="tab='information'">内置模块<strong>{{ information?.php_modules.length ?? '—' }}</strong></button>
         <button v-if="poolSites.length" @click="tab='diagnostics'">FPM 任务数<strong>{{currentPoolReport?.metrics.tasks??'—'}}</strong></button>
         <button v-if="poolSites.length" @click="tab='diagnostics'">当前内存<strong>{{currentPoolReport?poolMetric(currentPoolReport.metrics.memory_bytes,1048576,' MiB'):'—'}}</strong></button>
        </div>
        <el-alert v-if="infoError" :title="infoError" type="warning" :closable="false"/>
        <h4>PHP-FPM 服务</h4>
        <div class="svc-tools" v-if="poolSites.length">
          <el-select aria-label="服务所属网站" :model-value="poolSiteID" :disabled="restartingPool" @update:model-value="selectPool">
           <el-option v-for="site in poolSites" :key="site.id" :value="site.id" :label="site.domain"/>
          </el-select>
          <span v-if="poolLoading">读取中</span>
          <el-button v-if="canRestartPool" :loading="restartingPool" type="primary" @click="restartPool">重启 PHP-FPM</el-button>
          <el-button v-if="canEditSite" @click="tab='tuning'">性能调整</el-button>
          <el-button @click="tab='service-log'">服务日志</el-button>
        </div>
        <el-alert v-if="poolError" :title="poolError" type="error" :closable="false"/>
        <p class="svc-tip">{{poolSites.length?'每个站点独立运行 PHP-FPM。上方进程指标和重启操作只针对所选站点。':'当前版本没有独立的站点进程，可先在网站设置中绑定 PHP。'}}</p>
        <div class="svc-actions"><el-button @click="tab='upload-limits'">上传限制</el-button><el-button @click="tab='execution-limit'">超时限制</el-button><el-button @click="tab='slow-log'">慢请求日志</el-button></div>
        <dl v-if="runtime" class="php-runtime-details">
          <dt>版本</dt><dd>{{ runtime.version }}</dd>
          <dt>安装标识</dt><dd>{{ runtime.id }}</dd>
          <template v-if="information">
            <dt>运行接口</dt><dd>{{information.sapi}} · {{information.architecture}} {{information.thread_safety || ''}}</dd>
            <dt>核对时间</dt><dd>{{formatPanelDateTime(information.observed_at)}}</dd>
          </template>
          <dt>程序</dt><dd>{{ runtime.binary }}</dd>
          <dt>安装状态</dt><dd>{{ runtime.status === 'installed' || runtime.status === 'verified_base' ? '已安装' : runtime.status }}</dd>
          <dt>绑定网站</dt><dd>{{ sites.length }} 个</dd>
        </dl>
        <el-button v-if="runtime && canReadConfiguration" type="danger" plain :icon="Delete" :disabled="busy(runtime.id)||submitting||restartingPool" @click="visible=false;emit('retire',runtime.id)">卸载当前版本</el-button>
        <el-empty v-if="!runtime" description="当前运行时需要重新核对" :image-size="64" />
      </el-tab-pane>
      <el-tab-pane label="PHP 运行信息" name="information">
        <section v-loading="infoLoading" aria-label="PHP-FPM 运行信息" class="extension-list">
          <el-alert v-if="infoError" :title="infoError" type="error" :closable="false" />
          <template v-if="information">
            <dl class="php-runtime-details">
              <dt>PHP 版本</dt><dd>{{ information.version }}</dd>
              <dt>运行接口</dt><dd>{{ information.sapi }}</dd>
              <dt>架构</dt><dd>{{ information.architecture }}</dd>
              <dt v-if="information.thread_safety">线程安全</dt><dd v-if="information.thread_safety">{{ information.thread_safety }}</dd>
              <dt>核对时间</dt><dd>{{ formatPanelDateTime(information.observed_at) }}</dd>
            </dl>
            <h4>编译内置模块（{{modules.length}} / {{information.php_modules.length}}）</h4>
            <el-input clearable v-model="moduleFilter" aria-label="查询内置模块" placeholder="查找已编译的 PHP 模块"/>
            <div class="php-info-modules"><el-tag v-for="item in modules" :key="item" type="info">{{ item }}</el-tag></div>
            <template v-if="information.zend_modules.length">
              <h4>内置 Zend 模块</h4>
              <div class="php-info-modules"><el-tag v-for="item in information.zend_modules" :key="item" type="info">{{ item }}</el-tag></div>
            </template>
            <p class="extension-intro">各站点单独启用的扩展可在「网站与 PHP 参数」中查看。</p>
          </template>
          <el-button :loading="infoLoading" @click="refreshInformation">重新核对</el-button>
        </section>
      </el-tab-pane>
      <el-tab-pane v-if="canReadConfiguration" label="PHP 基础配置" name="runtime-configuration" lazy>
        <PHPRuntimeINISettings v-if="configurationOpen && release.startsWith('php-8.')" :release="release" :api="api" />
        <PHPRequestDefaults v-if="configurationOpen && release.startsWith('php-8.')" :key="release"
          :release="release" mode="memory-limit" :api="api" />
        <section v-if="configurationOpen" v-loading="configurationLoading" aria-label="当前 PHP 版本基础配置" class="extension-list">
          <el-alert v-if="configurationError" :title="configurationError" type="error" :closable="false" />
          <template v-if="configuration">
            <div class="php-log-heading">
              <h4>php.ini</h4>
              <el-button size="small" @click="downloadConfiguration">下载 php.ini</el-button>
            </div>
            <p class="php-site-detail">{{ configuration.path }}</p>
            <p class="php-site-detail">各站点的 FPM 参数在「FPM 配置文件」中查看。</p>
            <ConfigBrowser :content="configuration.content" name="php.ini 内容" search-label="搜索 php.ini"/>
          </template>
          <el-button :loading="configurationLoading" @click="refreshConfiguration">重新核对</el-button>
        </section>
      </el-tab-pane>
      <el-tab-pane label="扩展管理" name="extensions">
        <p class="extension-intro">
          扩展按 PHP 版本分别编译。安装后，在「网站设置 → PHP 参数」为对应网站启用。
        </p>
        <el-alert v-if="error" :title="error" type="error" :closable="false" />
        <div class="runtime-shortcuts">
          <el-input v-model="extensionQuery" clearable placeholder="搜索扩展名称或版本" aria-label="筛选 PHP 扩展"/>
          <el-select v-model="extensionState" aria-label="扩展状态"><el-option v-for="[key,label] in [['all','全部状态'],['installed','已安装'],['compiled','编译内置'],['available','可安装'],['needs_attention','需要检查']]" :key="key" :label="label" :value="key"/></el-select>
          <small>{{visibleExtensions.length}} / {{catalogExtensions.length}}</small>
        </div>

        <el-alert v-if="infoError" type="warning" :title="infoError" :closable="false"/>
        <el-table class="extension-list" v-loading="loading||infoLoading" :data="visibleExtensions" empty-text="没有匹配的扩展" row-key="extension.id">
          <el-table-column type="expand"><template #default="{row}">
            <dl class="php-runtime-details">
              <dt>扩展标识</dt><dd>{{row.extension.id}}</dd>
              <template v-if="row.extension.sha256"><dt>源包 SHA-256</dt><dd>{{row.extension.sha256}}</dd></template><template v-else><dt>模块来源</dt><dd>随 PHP {{runtime?.version}} 编译，无法单独卸载</dd></template>
              <template v-if="row.manifest"><dt>PHP ABI</dt><dd>{{row.manifest.abi.extension_build}}</dd><dt>架构</dt><dd>{{row.manifest.abi.architecture}}</dd><dt>模块 SHA-256</dt><dd>{{row.manifest.module_sha256}}</dd></template>
            </dl>
          </template></el-table-column>
          <el-table-column label="扩展名称" min-width="135" prop="extension.name" sortable><template #default="{row}"><strong :data-extension="row.extension.id" class="extension-card-name">{{row.extension.name}}</strong><div class="php-site-detail">{{row.extension.version}}</div></template></el-table-column>
          <el-table-column label="说明" min-width="168"><template #default="{row}">{{extensionDescriptions[row.extension.name.toLowerCase()]||(row.status==='compiled'?'随当前 PHP 版本提供':row.extension.id)}}<div v-if="row.error" class="extension-error">{{row.error}}</div></template></el-table-column>
          <el-table-column label="状态" min-width="106"><template #default="{row}"><el-tag :type="row.status==='installed'?'success':row.status==='needs_attention'?'danger':'info'">{{row.status==='compiled'?'已内置':row.status==='installed'?'已安装':row.status==='not_installed'?'未安装':'需核对'}}</el-tag></template></el-table-column>
          <el-table-column label="操作" width="96"><template #default="{row}">
            <el-button link type="primary" v-if="row.status==='not_installed'" :disabled="busy(release)||submitting" @click="install(row.extension.id)">安装</el-button>
            <el-button link type="primary" v-else-if="row.status==='installed'" @click="tab='sites'">管理网站</el-button>
            <el-button link v-else-if="row.status==='compiled'" @click="moduleFilter=row.extension.name;tab='information'">运行信息</el-button>
            <el-button link v-else @click="refresh">重新核对</el-button>
          </template></el-table-column>
        </el-table>
      </el-tab-pane>
      <el-tab-pane label="网站与 PHP 参数" name="sites">
        <el-table :data="sites" empty-text="没有网站绑定这个精确 PHP 版本" max-height="440">
          <el-table-column label="网站" min-width="142">
            <template #default="{ row }">
              <strong>{{ row.name }}</strong>
              <small class="php-site-detail">{{ row.domain }}</small>
            </template>
          </el-table-column>
          <el-table-column label="已保存的站点参数" min-width="175">
            <template #default="{ row }">
              <span v-if="!hasPool(row)">无 PHP-FPM 池</span>
              <span v-else-if="!row.settings?.php">沿用默认池配置</span>
              <template v-else>
                <span>{{ row.settings.php.process_manager === 'dynamic' ? '动态' : '按需' }} · 最多 {{ row.settings.php.max_children }} 个子进程</span>
                <small class="php-site-detail">内存 {{ row.settings.php.memory_mb }} MiB · {{ row.settings.php.max_requests }} 次请求后回收</small>
                <small v-if="row.settings.php.process_manager === 'dynamic'" class="php-site-detail">
                  预启动 {{ row.settings.php.dynamic_spare?.start_servers ?? 1 }} · 空闲 {{ row.settings.php.dynamic_spare?.min_spare_servers ?? 1 }}–{{ row.settings.php.dynamic_spare?.max_spare_servers ?? 1 }}
                </small>
              </template>
            </template>
          </el-table-column>
          <el-table-column label="操作" min-width="130">
            <template #default="{ row }">
              <div v-if="hasPool(row)" class="php-site-actions">
                <el-button v-if="canEditSite" link type="primary" @click="openSiteParameters(row.id)">调整参数</el-button>
                <el-button link type="primary" @click="openPoolDiagnostics(row)">查看负载</el-button>
              </div>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>
      <el-tab-pane v-for="view in parameterTabs" :key="view.name" :label="view.label" :name="view.name" lazy>
        <PHPRequestDefaults v-if="(view.name === 'upload-limits' || view.name === 'execution-limit' || view.name === 'disabled-functions') && tab === view.name && canReadConfiguration && release.startsWith('php-8.')"
          :release="release" :api="api" :mode="view.name" />
        <PHPSessionPolicy v-if="view.name === 'session' && tab === 'session' && canReadConfiguration && release.startsWith('php-8.')"
          :release="release" :api="api" />
        <el-table v-if="tab === view.name" :data="poolSites" empty-text="当前版本没有已绑定的 PHP-FPM 网站" max-height="440">
          <el-table-column label="网站" min-width="145">
            <template #default="{ row }">
              <strong>{{ row.name }}</strong>
              <small class="php-site-detail">{{ row.domain }}</small>
            </template>
          </el-table-column>
          <template v-if="view.name === 'upload-limits'">
            <el-table-column label="PHP 单文件上限" min-width="138">
              <template #default="{ row }">
                {{ row.settings?.php?.upload_mb === undefined ? "运行时默认" : `${row.settings.php.upload_mb} MiB` }}
              </template>
            </el-table-column>
            <el-table-column label="PHP POST 上限" min-width="136">
              <template #default="{ row }">
                {{ row.settings?.php?.post_mb === undefined ? "运行时默认" : `${row.settings.php.post_mb} MiB` }}
              </template>
            </el-table-column>
            <el-table-column label="单次最多文件" min-width="115">
              <template #default="{ row }">
                {{ row.settings?.php?.max_file_uploads ?? "运行时默认" }}
              </template>
            </el-table-column>
            <el-table-column label="Nginx 上限联动" min-width="132">
              <template #default="{ row }">
                {{ row.settings?.web_server === "apache" || row.settings?.load_balance_domain ? "不适用" : row.settings?.php?.sync_nginx_upload_limit ? "已配置" : "未配置" }}
              </template>
            </el-table-column>
          </template>
          <template v-else-if="view.name === 'execution-limit'">
            <el-table-column label="PHP 脚本执行上限" min-width="150">
              <template #default="{ row }">
                {{ row.settings?.php?.max_execution_seconds === undefined ? "运行时默认" : row.settings.php.max_execution_seconds === 0 ? "不限" : `${row.settings.php.max_execution_seconds} 秒` }}
              </template>
            </el-table-column>
            <el-table-column label="输入解析上限" min-width="140">
              <template #default="{ row }">
                {{ inputTimeLabel(row.settings?.php?.max_input_time_seconds) }}
              </template>
            </el-table-column>
            <el-table-column label="每类输入变量上限" min-width="140">
              <template #default="{ row }">
                {{ row.settings?.php?.max_input_variables ?? "运行时默认" }}
              </template>
            </el-table-column>
          </template>
          <template v-else-if="view.name === 'session'">
            <el-table-column label="会话文件清理阈值" min-width="150">
              <template #default="{ row }">
                {{ row.settings?.php?.session_gc_lifetime_seconds ? row.settings.php.session_gc_lifetime_seconds + ' 秒' : '运行时默认' }}
                <small class="php-site-detail">{{ row.settings?.php?.redis_session_instance ? "本站专用 Redis" : "本站私有目录" }}</small>
              </template>
            </el-table-column>
            <el-table-column label="会话 Cookie" min-width="245">
              <template #default="{ row }">
                <div v-if="Object.values(row.settings?.php?.session_cookies ?? {}).some(Boolean)" class="php-info-modules">
                  <el-tag v-if="row.settings.php.session_cookies.http_only" effect="plain">
                    HttpOnly {{ row.settings.php.session_cookies.http_only === 'on' ? '开启' : '关闭' }}
                  </el-tag>
                  <el-tag v-if="row.settings.php.session_cookies.secure" effect="plain">
                    Secure {{ row.settings.php.session_cookies.secure === 'on' ? '开启' : '关闭' }}
                  </el-tag>
                  <el-tag v-if="row.settings.php.session_cookies.same_site" effect="plain">
                    SameSite {{ row.settings.php.session_cookies.same_site }}
                  </el-tag>
                  <el-tag v-if="row.settings.php.session_cookies.strict_mode" effect="plain">
                    严格 ID {{ row.settings.php.session_cookies.strict_mode === 'on' ? '开启' : '关闭' }}
                  </el-tag>
                </div>
                <span v-else>沿用运行时</span>
              </template>
            </el-table-column>
          </template>
          <el-table-column v-else label="已保存的函数限制" min-width="240">
            <template #default="{ row }">
              <div v-if="row.settings?.php?.block_process_functions || row.settings?.php?.disabled_functions?.length" class="php-info-modules">
                <el-tag v-if="row.settings.php.block_process_functions" type="warning" effect="plain">进程执行函数已禁用</el-tag>
                <el-tag v-for="name in row.settings.php.disabled_functions || []" :key="name" type="info" effect="plain">{{ name }}</el-tag>
              </div>
              <span v-else>沿用运行时默认设置</span>
            </template>
          </el-table-column>
          <el-table-column v-if="canEditSite" label="操作" width="105">
            <template #default="{ row }">
              <el-button link type="primary" @click="openSiteParameters(row.id)">调整参数</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>
      <el-tab-pane v-for="view in poolTabs" :key="view.name" :label="view.label" :name="view.name" lazy>
        <el-empty v-if="tab === view.name && poolSites.length === 0" description="当前版本没有已绑定的 PHP-FPM 网站" :image-size="64">
          <el-button @click="tab='information'">查看版本信息</el-button>
          <el-button @click="tab='extensions'">管理扩展</el-button>
        </el-empty>
        <section v-else-if="tab === view.name" :aria-label="view.label">
          <el-select aria-label="PHP-FPM 站点" class="php-release-select" :model-value="poolSiteID" @update:model-value="selectPool">
            <el-option v-for="site in poolSites" :key="site.id" :value="site.id" :label="`${site.name} · ${site.domain}`" />
          </el-select>
          <el-button v-if="canEditSite && poolSiteID" link type="primary" class="php-pool-settings" @click="openSiteParameters(poolSiteID)">调整站点 PHP 参数</el-button>
          <div v-if="view.name === 'diagnostics'" class="svc-tools">
            <el-checkbox v-model="autoPool">每 5 秒采样</el-checkbox>
            <span class="svc-tip">仅统计所选网站。队列为等待接收的请求数，峰值取最近 60 次采样。CPU 单核为 100%。</span>
          </div>
          <div v-loading="poolLoading && !currentPoolReport" class="php-pool-diagnostics">
            <MetricStrip v-if="view.name === 'diagnostics'" title="PHP-FPM" :key="poolSamples.at(-1)?.values.length" :columns="poolSamples.at(-1)?.values.length === fpmColumns.length ? fpmColumns : phpColumns" :samples="poolSamples"/>
            <el-alert v-if="poolError" :title="poolError" type="error" :closable="false" />
            <template v-if="currentPoolReport">
              <div v-if="view.name === 'diagnostics' && currentPoolReport.state === 'running'" class="svc-tools">
                <span v-if="currentPoolReport.metrics.fpm" class="svc-tip">
                  业务池计数不含采集进程。{{ currentPoolReport.slow_log_seconds ? '慢请求阈值 ' + currentPoolReport.slow_log_seconds + ' 秒。' : '慢日志未开启，慢请求计数不可用。' }}
                </span>
                <span v-else class="svc-tip">{{ currentPoolReport.metrics.status_enabled ? '状态套接字暂不可用，保留队列与系统读数。' :
                  release.startsWith('php-8.') ? '独立状态采集未开启。开启后可查看空闲、活跃进程和累计请求。' : '独立状态采集仅支持 PHP 8。' }}</span>
                <el-button v-if="canEditSite && release.startsWith('php-8.')" link type="primary" @click="tab='tuning'">采集设置</el-button>
              </div>
              <dl v-if="view.name === 'diagnostics'" class="php-runtime-details">
                <template v-if="currentPoolReport.metrics.fpm">
                  <dt>业务池启动时间</dt><dd>{{ formatPanelDateTime(currentPoolReport.metrics.fpm.started_at * 1000) }}</dd>
                  <dt>队列历史峰值</dt><dd>{{ currentPoolReport.metrics.fpm.peak_queue ?? "—" }}</dd>
                  <dt>最大活跃进程</dt><dd>{{ currentPoolReport.metrics.fpm.peak_active }}</dd>
                  <dt>达到进程上限次数</dt><dd>{{ currentPoolReport.metrics.fpm.max_children_reached }}</dd>
                </template>
                <dt>服务状态</dt><dd>{{ poolStates[currentPoolReport.state] }}</dd>
                <dt>队列监听上限</dt><dd>{{ currentPoolReport.metrics.listen_queue_len ?? '—' }}</dd>
                <dt>队列采样峰值</dt><dd>{{ queuePeak ?? '—' }}</dd>
                <dt>进程管理方式</dt><dd>{{ selectedPool?.settings?.php?.process_manager || '继承配置' }}</dd>
                <dt>最大子进程数</dt><dd>{{ selectedPool?.settings?.php?.max_children ?? '继承配置' }}</dd>
                <dt>回收请求数</dt><dd>{{ selectedPool?.settings?.php?.max_requests ?? '继承配置' }}</dd>
                <dt>累计 CPU 时间</dt><dd>{{ poolMetric(currentPoolReport.metrics.cpu_nanoseconds, 1e9, ' 秒') }}</dd>
                <dt>采样时间</dt><dd>{{ formatPanelDateTime(currentPoolReport.sampled_at) }}</dd>
              </dl>
              <el-button v-if="view.name === 'diagnostics' && canEditSite" @click="tab='tuning'" :disabled="restartingPool">性能调整</el-button>
              <el-button v-if="view.name === 'diagnostics' && canRestartPool" type="warning" plain
                :loading="restartingPool" @click="restartPool">重启 PHP-FPM</el-button>
              <el-input v-if="view.name === 'service-log' && poolLogs.service || view.name === 'slow-log' && poolLogs.slow"
                v-model="logKeyword" clearable maxlength="200"
                aria-label="筛选当前 PHP 日志" placeholder="在当前日志中搜索" class="php-log-search" />
              <template v-if="view.name === 'fpm-config'">
                <div v-if="currentPoolReport.fpm_config_state === 'ready' && currentPoolReport.fpm_config">
                  <div class="php-log-heading">
                    <h4>已核对的站点 FPM 配置</h4>
                    <el-button size="small" @click="downloadFPMConfig">下载配置</el-button>
                  </div>
                  <ConfigBrowser :key="poolSiteID" :content="currentPoolReport.fpm_config" name="当前站点 FPM 配置" search-label="查找 FPM 指令"/>
                </div>
                <el-alert v-else-if="currentPoolReport.fpm_config_state === 'differs'" title="配置文件与本站受管设置有差异，请从服务器核对原文件" type="warning" :closable="false" />
                <el-alert v-else-if="currentPoolReport.fpm_config_state === 'restricted'" title="配置文件仅完整主机管理员可查看" type="info" :closable="false" />
                <el-alert v-else title="暂时无法核对当前 FPM 配置" type="warning" :closable="false" />
              </template>
              <template v-if="view.name === 'service-log'">
                <div class="php-log-heading">
                  <h4>PHP-FPM 服务日志</h4>
                  <el-button v-if="poolLogs.service" size="small" :disabled="!filteredPoolLogs.service"
                    @click="downloadPoolLog('service')">下载服务日志</el-button>
                </div>
                <el-alert v-if="currentPoolReport.journal_state === 'restricted'" title="服务日志仅完整管理员可查看" type="info" :closable="false" />
                <el-alert v-else-if="currentPoolReport.journal_state === 'unavailable'" title="暂时无法读取服务日志" type="warning" :closable="false" />
                <pre v-else-if="filteredPoolLogs.service" class="php-pool-log">{{ filteredPoolLogs.service }}</pre>
                <el-empty v-else :description="poolLogs.service ? '没有匹配的服务日志' : '当前没有服务日志'" :image-size="52" />
                <small v-if="currentPoolReport.log_truncated">仅显示有限范围内的日志。</small>
              </template>
              <template v-else-if="view.name === 'slow-log'">
                <div class="php-log-heading">
                  <h4>PHP-FPM 慢请求日志</h4>
                  <el-button v-if="poolLogs.slow" size="small" :disabled="!filteredPoolLogs.slow"
                    @click="downloadPoolLog('slow')">下载慢请求日志</el-button>
                </div>
                <el-alert v-if="currentPoolReport.slow_log_state === 'restricted'" title="慢请求日志仅完整管理员可查看" type="info" :closable="false" />
                <el-alert v-else-if="!currentPoolReport.slow_log_state || currentPoolReport.slow_log_state === 'unavailable'" title="暂时无法读取慢请求日志" type="warning" :closable="false" />
                <template v-else>
                  <p>{{ currentPoolReport.slow_log_state === 'ready' ? `记录超过 ${currentPoolReport.slow_log_seconds} 秒的请求` : '记录已关闭' }}</p>
                  <pre v-if="filteredPoolLogs.slow" class="php-pool-log">{{ filteredPoolLogs.slow }}</pre>
                  <el-empty v-else :description="poolLogs.slow ? '没有匹配的慢请求日志' : '当前没有慢请求记录'" :image-size="52" />
                  <small v-if="currentPoolReport.slow_log_truncated">显示最新记录，磁盘保留当前及上一份轮转日志。</small>
                </template>
              </template>
            </template>
          </div>
        </section>
      </el-tab-pane>
    </el-tabs>
    </ServiceWindow>
  </el-dialog>
</template>
<style scoped>
.php-runtime-tabs > :deep(.el-tabs__header) { display: none; }
.php-version-guidance { margin: 12px 0 0; background: var(--store-selected); color: var(--store-accent); border-radius: 6px; padding: 9px 11px; }
.php-info-modules { display: flex; flex-wrap: wrap; gap: 8px; }

.php-pool-diagnostics { min-height: 140px; }
.php-pool-settings { margin: 0 12px 12px; }
.php-site-detail { display: block; color: var(--el-text-color-secondary); overflow-wrap: anywhere; }
.php-site-actions { display: flex; flex-wrap: wrap; gap: 2px 8px; }
.php-site-actions .el-button { margin: 0; }
.php-log-search { width: min(320px, 100%); }
.php-log-heading { display: flex; align-items: center; justify-content: space-between; gap: 6px 12px; flex-wrap: wrap; }
.php-pool-log { max-height: 260px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; background: var(--panel-bg, #f2f5f8); padding: 12px; border-radius: 6px; }
.php-runtime-details { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 10px 14px; }
.php-runtime-details dt { color: var(--el-text-color-secondary); }
.php-runtime-details dd { margin: 0; overflow-wrap: anywhere; }
.extension-intro {
  color: #60756a;
  line-height: 1.8;
  margin: 0 0 20px;
}
.extension-list {
  min-height: 100px;
}
.extension-error{color:var(--el-color-danger)}
</style>
