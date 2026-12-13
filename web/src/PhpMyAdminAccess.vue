<script setup lang="ts">

import MetricStrip from "./MetricStrip.vue"
import { responseTimes } from "./serviceSamples"
import ServiceWindow from './ServiceWindow.vue'

import { computed, onBeforeUnmount, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";
import ComposeServiceControls from "./ComposeServiceControls.vue";
import PhpMyAdminPortalSetup from "./PhpMyAdminPortalSetup.vue";
import { isComposeHostPort, isPhpMyAdminTemplate } from "./composeHostPorts";
import { localForwardCommand } from "./localForwardCommand";
import { formatPanelDateTime } from "./panelTime";

interface HTTPSCandidate {
  site_id: string;
  domain: string;
  revision: number;
  panel_only: boolean;
}

interface HTTPSReport extends HTTPSCandidate {
  project_id: string;
  observed_at: string;
}

interface PortalRuntime {
  project_id: string;
  name: string;
  template_id: string;
  port: number;
  php_version: string;
}

interface AccessReport {
  project_id: string;
  template_id: string;
  image: string;
  observed_at: string;
  database_mode: "local_socket" | "chosen_at_login";
  database_reachability?: "reachable" | "unavailable";
  listener: { port: number; http_status: number; elapsed_ms: number };
  php?: { version: string; extensions: string[] };
  https_candidates?: HTTPSCandidate[];
}

const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown, key?: string) => Promise<T>;
  project: { id: string; name: string; state?: string };
  busy?: boolean;
  movedSite?: string;
}>();
type ServiceAction = "start" | "stop" | "restart";
const emit = defineEmits<{ close: []; service: [operation: ServiceAction]; logs: []; moved: [project: string, site: string] }>();
const extensionFilter=ref('')
const checks=computed(()=>[
 {name:'容器 HTTP',value:!report.value?'待核对':responding.value?'已响应':'无响应',target:'diagnose'},
 {name:'数据库访问',value:!report.value?'待核对':report.value.database_mode!=='local_socket'?'登录时选择':report.value.database_reachability==='reachable'?'连接通过':report.value.database_reachability==='unavailable'?'无法连接':'未采集',target:'access'},
 {name:'HTTPS 候选站点',value:report.value?.https_candidates===undefined?'未采集':report.value.https_candidates.length+' 个',target:'access'},
 {name:'PHP 已加载扩展',value:report.value?.php?report.value.php.extensions.length+' 个':'未采集',target:'runtime'}
])
const tab = ref("service");
const pmaPages=computed(()=>report.value?[
 ['service','服务','运行管理'],['access','访问设置'],['runtime','PHP 版本'],['security','安全设置','连接与权限'],['diagnose','连接诊断']
] as const:[['service','服务']] as const)
const probes=ref<{time:string;elapsed:number;code:number;db:string}[]>([])
const lastFive=computed(()=>probes.value.slice(0,5))
type Probe = typeof probes.value[number];
const probeFilter = ref<"all"|"http"|"database"|"slow">("all");
const threshold = ref<number>(500);
const failedHTTP = (item: Probe) => item.code < 200 || item.code >= 400;
const failedDatabase = (item: Probe) => item.db === "未通过";
const slowHTTP = (item: Probe) => !failedHTTP(item) && Number.isSafeInteger(threshold.value) && item.elapsed >= threshold.value;
const probeFilters = computed(() => [
  ["all","全部",probes.value], ["http","HTTP 异常",probes.value.filter(failedHTTP)],
  ["database","数据库异常",probes.value.filter(failedDatabase)], ["slow","慢响应",probes.value.filter(slowHTTP)],
] as const);
const displayed = computed(() => probeFilters.value.find(item => item[0] === probeFilter.value)![2]);
const extensionGroups = {
  "数据库": ["mysqli","mysqlnd","pdo","pdo_mysql"],
  "文本处理": ["mbstring","iconv","intl"],
  "压缩": ["zip","zlib","bz2"],
  "会话与加密": ["session","openssl","sodium"],
};
const extensionGroup = ref<keyof typeof extensionGroups>();
const extensions = computed(() => (report.value?.php?.extensions ?? []).filter(name =>
  (!extensionGroup.value || extensionGroups[extensionGroup.value].includes(name.toLowerCase())) &&
  name.toLowerCase().includes(extensionFilter.value.trim().toLowerCase())));

const tunnelHost=ref('')
const tunnelUser = ref("");
const tunnelPort = ref<number>();
const commandBox = ref<HTMLTextAreaElement>();
const copyStatus = ref("");
const tunnelCommand = computed(() => browserURL.value && report.value
  ? localForwardCommand(tunnelHost.value, tunnelUser.value, tunnelPort.value, localPort.value, report.value.listener.port)
  : "");
async function copyForward() {
  const value = tunnelCommand.value;
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    if (value === tunnelCommand.value) copyStatus.value = "已复制";
  } catch {
    if (value !== tunnelCommand.value) return;
    commandBox.value?.focus();
    commandBox.value?.select();
    copyStatus.value = "已选中命令，请手动复制";
  }
}
const autoProbe = ref(false);
let probeTimer: ReturnType<typeof setInterval> | undefined;
function stopProbes() {
  clearInterval(probeTimer);
  probeTimer = undefined;
}
watch([autoProbe, tab], ([enabled, page]) => {
  stopProbes();
  if (!enabled || page !== "diagnose") { autoProbe.value = false; return; }
  probeTimer = setInterval(() => {
    if (!document.hidden && running.value && !loading.value && !props.busy && !changingHTTPS.value) void refresh();
  }, 10000);
});
const latency = computed(() => responseTimes(probes.value));
const latencySeries = computed(() => probes.value.map(p => ({
  at: Date.parse(p.time), values: [failedHTTP(p) ? null : p.elapsed],
})).filter(p => Number.isFinite(p.at)).sort((a,b) => a.at-b.at));
function downloadChecks() {
  if (!displayed.value.length) return;
  const data = displayed.value.map(p => [new Date(p.time).toISOString(), p.code, p.elapsed, p.db].join(","));
  const url = URL.createObjectURL(new Blob(["\uFEFF检查时间 UTC,HTTP 状态,响应毫秒,数据库连接\r\n",data.join("\r\n")], {type:"text/csv;charset=utf-8"}));
  const link = document.createElement("a");
  link.href = url;
  link.download = "phpmyadmin-checks.csv";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
const loading = ref(false);
const report = ref<AccessReport>();
const error = ref("");
const forwardedPort = ref<number>();
const selectedHTTPS = ref("");
const setupHTTPS = ref(false);
const HTTPSProof = ref<HTTPSReport>();
const HTTPSLoading = ref(false);
const HTTPSError = ref("");
const HTTPSNotice = ref("");
const HTTPSLaunch = ref("");
const changingHTTPS = ref(false);
const portalRuntimes = ref<PortalRuntime[]>();
const runtimeTarget = ref("");
let httpsSequence = 0;
let request = 0;
const running = computed(() => props.project.state === "running");
const status = computed(() => report.value?.listener.http_status || 0);
const responding = computed(() => status.value >= 200 && status.value < 400);
const localPort = computed(() => forwardedPort.value ?? report.value?.listener.port);
const browserURL = computed(() => {
  const port = localPort.value;
  if (!responding.value || port === undefined || !Number.isSafeInteger(port) || port < 1 || port > 65535) return "";
  return `http://127.0.0.1:${port}/`;
});

watch(tunnelCommand, () => { copyStatus.value = ""; });
const safeDomain = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
function clearHTTPSProof() {
  httpsSequence++;
  HTTPSProof.value = undefined;
  HTTPSLoading.value = false;
  changingHTTPS.value = false;
  HTTPSLaunch.value = "";
  HTTPSError.value = "";
  HTTPSNotice.value = "";
  portalRuntimes.value = undefined;
  runtimeTarget.value = "";
}

async function verifyHTTPS() {
  const site = report.value?.https_candidates?.find(item => item.site_id === selectedHTTPS.value);
  if (!site || !responding.value || !running.value || HTTPSLoading.value || changingHTTPS.value) return;
  clearHTTPSProof();
  const project = props.project.id, ticket = httpsSequence;
  HTTPSLoading.value = true;
  try {
    const result = await props.api<HTTPSReport>(`/docker/projects/${project}/phpmyadmin-https/${site.site_id}`);
    if (ticket !== httpsSequence) return;
    if (result.project_id !== project || result.site_id !== site.site_id || result.domain !== site.domain ||
        result.revision !== site.revision || result.panel_only !== site.panel_only || !Number.isFinite(Date.parse(result.observed_at))) {
      throw new Error("HTTPS 入口回执与所选站点不符");
    }
    HTTPSProof.value = result;
  } catch (cause) {
    if (ticket === httpsSequence) HTTPSError.value = cause instanceof Error ? cause.message : "HTTPS 入口核对失败";
  } finally {
    if (ticket === httpsSequence) HTTPSLoading.value = false;
  }
}

function currentHTTPSRoute(proof: HTTPSReport) {
  return `/docker/projects/${proof.project_id}/phpmyadmin-https/${proof.site_id}`;
}

async function changeHTTPSPolicy() {
  const proof = HTTPSProof.value, ticket = httpsSequence;
  if (!proof || changingHTTPS.value || HTTPSLoading.value) return;
  const only = !proof.panel_only;
  changingHTTPS.value = true;
  HTTPSLaunch.value = HTTPSError.value = HTTPSNotice.value = "";
  try {
    await ElMessageBox.confirm(
      only ? "启用后，必须先在云栈面板取得访问授权，再用数据库账号登录。"
        : "允许访客直接打开此 HTTPS 地址，phpMyAdmin 仍要求数据库账号登录。",
      only ? "启用面板授权访问" : "恢复直接 HTTPS 访问",
      { type: "warning", confirmButtonText: "确认更改", cancelButtonText: "取消" },
    );
    if (ticket !== httpsSequence || HTTPSProof.value !== proof) return;
    const keyName = `panel-pma-policy-${proof.project_id}-${proof.site_id}-${proof.revision}-${only}`;
    const stored = sessionStorage.getItem(keyName);
    const key = stored && /^[a-f0-9]{32}$/.test(stored) ? stored :
      Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, "0")).join("");
    sessionStorage.setItem(keyName, key);
    const submitted = await props.api<{ job_id: string }>(currentHTTPSRoute(proof) + "/policy", "POST", {
      expected_revision: proof.revision,
      panel_only: only,
    }, key);
    if (!/^[a-f0-9]{32}$/.test(submitted.job_id)) throw new Error("入口配置任务无法核对");
    for (let attempt = 0; attempt < 100; attempt++) {
      if (ticket !== httpsSequence) return;
      const job = await props.api<{ id: string; site_id: string; kind: string; state: string; error: string }>(`/jobs/${submitted.job_id}`);
      if (job.id !== submitted.job_id || job.site_id !== proof.site_id || job.kind !== "configure_site") {
        throw new Error("入口配置任务与所选网站不符");
      }
      if (job.state === "succeeded") {
        sessionStorage.removeItem(keyName);
        await refresh();
        if (selectedHTTPS.value === proof.site_id) await verifyHTTPS();
        if (HTTPSProof.value?.site_id === proof.site_id && HTTPSProof.value.panel_only === only) {
          HTTPSNotice.value = only ? "面板授权访问已启用" : "已恢复直接 HTTPS 访问";
        }
        return;
      }
      if (!["queued", "running"].includes(job.state)) throw new Error(job.error || "入口配置未完成");
      await new Promise(resolve => setTimeout(resolve, 1250));
    }
    throw new Error("入口配置仍在执行，请在任务中心核对");
  } catch (cause) {
    if (ticket === httpsSequence && cause instanceof Error) HTTPSError.value = cause.message;
  } finally {
    if (ticket === httpsSequence) changingHTTPS.value = false;
  }
}

async function readPortalRuntimes() {
  const proof = HTTPSProof.value, ticket = httpsSequence;
  if (!proof?.panel_only || changingHTTPS.value) return;
  changingHTTPS.value = true;
  portalRuntimes.value = undefined;
  runtimeTarget.value = "";
  HTTPSError.value = "";
  try {
    const choices = await props.api<PortalRuntime[]>(currentHTTPSRoute(proof) + "/runtimes");
    if (ticket !== httpsSequence) return;
    if (!Array.isArray(choices) || choices.length > 8 || new Set(choices.map(item => item.project_id)).size !== choices.length ||
        choices.some(item => !/^[a-f0-9]{32}$/.test(item.project_id) || item.project_id === proof.project_id ||
          !isPhpMyAdminTemplate(item.template_id) || !isComposeHostPort(item.template_id, item.port) ||
          typeof item.name !== "string" || !item.name || item.name.length > 256 ||
          !/^\d{1,2}\.\d{1,2}\.\d{1,3}(?:[-+][A-Za-z0-9.+~-]{1,80})?$/.test(item.php_version))) {
      throw new Error("无法核对可选运行环境");
    }
    portalRuntimes.value = choices;
    runtimeTarget.value = choices.length === 1 ? choices[0].project_id : "";
  } catch (cause) {
    if (ticket === httpsSequence && cause instanceof Error) HTTPSError.value = cause.message;
  } finally {
    if (ticket === httpsSequence) changingHTTPS.value = false;
  }
}

async function movePortalRuntime() {
  const proof = HTTPSProof.value, ticket = httpsSequence;
  const target = portalRuntimes.value?.find(item => item.project_id === runtimeTarget.value);
  if (!proof?.panel_only || !target || changingHTTPS.value) return;
  changingHTTPS.value = true;
  HTTPSError.value = HTTPSNotice.value = HTTPSLaunch.value = "";
  try {
    try {
      await ElMessageBox.confirm(
        `${proof.domain} 将使用「${target.name}」的 PHP ${target.php_version}。当前入口的访问授权会过期，需要重新登录。`,
        "切换 phpMyAdmin 运行环境", { type: "warning", confirmButtonText: "切换", cancelButtonText: "取消" });
    } catch {
      return;
    }
    if (ticket !== httpsSequence) return;
    const keyName = `phpmyadmin-runtime:${proof.site_id}:${proof.revision}:${target.project_id}`;
    const saved = sessionStorage.getItem(keyName);
    const key = saved && /^[a-f0-9]{32}$/.test(saved) ? saved :
      Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, "0")).join("");
    sessionStorage.setItem(keyName, key);
    const job = await props.api<{ job_id: string }>(currentHTTPSRoute(proof) + "/runtimes", "POST", {
      expected_revision: proof.revision, next_project: target.project_id,
    }, key);
    if (!/^[a-f0-9]{32}$/.test(job.job_id)) throw new Error("运行环境切换任务无法核对");
    for (let attempt = 0; attempt < 100 && ticket === httpsSequence; attempt++) {
      const current = await props.api<{ id: string; site_id: string; kind: string; state: string; error: string }>(`/jobs/${job.job_id}`);
      if (current.id !== job.job_id || current.site_id !== proof.site_id || current.kind !== "configure_site") {
        throw new Error("运行环境任务与原入口不符");
      }
      if (current.state === "succeeded") {
        sessionStorage.removeItem(keyName);
        if (ticket === httpsSequence) emit("moved", target.project_id, proof.site_id);
        return;
      }
      if (!["queued", "running"].includes(current.state)) {
        if (["failed", "cancelled"].includes(current.state)) sessionStorage.removeItem(keyName);
        throw new Error(current.error || "运行环境切换未完成");
      }
      await new Promise(resolve => setTimeout(resolve, 1250));
    }
    throw new Error("切换仍在执行，请在任务中心核对");
  } catch (cause) {
    if (ticket === httpsSequence && cause instanceof Error) HTTPSError.value = cause.message;
  } finally {
    if (ticket === httpsSequence) changingHTTPS.value = false;
  }
}

async function portalCreated(site: string) {
  const project = props.project.id;
  setupHTTPS.value = false;
  await refresh();
  if (project !== props.project.id || !report.value?.https_candidates?.some(item => item.site_id === site && item.panel_only)) {
    HTTPSError.value = "入口创建任务已完成。请刷新并核对对应站点。";
    return;
  }
  selectedHTTPS.value = site;
  await verifyHTTPS();
  if (HTTPSProof.value?.site_id === site && HTTPSProof.value.panel_only) {
    HTTPSNotice.value = "授权入口已创建并核对";
  }
}

async function createHTTPSLaunch() {
  const proof = HTTPSProof.value, ticket = httpsSequence;
  if (!proof?.panel_only || changingHTTPS.value || HTTPSLoading.value) return;
  changingHTTPS.value = true;
  HTTPSLaunch.value = HTTPSError.value = "";
  try {
    const out = await props.api<{ launch_url: string }>(currentHTTPSRoute(proof) + "/launch", "POST", {});
    if (ticket !== httpsSequence) return;
    const target = new URL(out.launch_url);
    if (target.origin !== `https://${proof.domain}` || target.pathname !== "/__yunzhan_phpmyadmin/launch" ||
        target.search || target.username || target.password || !/^#[a-f0-9]{64}$/.test(target.hash)) {
      throw new Error("面板授权地址无法核对");
    }
    HTTPSLaunch.value = target.href;
  } catch (cause) {
    if (ticket === httpsSequence) HTTPSError.value = cause instanceof Error ? cause.message : "无法生成面板访问授权";
  } finally {
    if (ticket === httpsSequence) changingHTTPS.value = false;
  }
}

async function refresh() {
  const id = props.project.id;
  const current = ++request;
  clearHTTPSProof();
  loading.value = true;
  error.value = "";
  if (tab.value !== "diagnose" || !running.value || report.value?.project_id !== id) report.value = undefined;
  if (props.project.state && !running.value) {
    loading.value = false;
    tab.value = "service";
    return;
  }
  try {
    const next = await props.api<AccessReport>(`/docker/projects/${id}/phpmyadmin-access`);
    if (current !== request || props.project.id !== id) return;
    if (next.project_id !== id || !isPhpMyAdminTemplate(next.template_id) || !Number.isFinite(Date.parse(next.observed_at)) ||
      !next.listener || !isComposeHostPort(next.template_id, next.listener.port) || !Number.isInteger(next.listener.http_status) ||
      next.listener.http_status !== 0 && (next.listener.http_status < 200 || next.listener.http_status > 599) ||
      !Number.isSafeInteger(next.listener.elapsed_ms) || next.listener.elapsed_ms < 0 ||
      !["chosen_at_login", "local_socket"].includes(next.database_mode) ||
      next.database_reachability !== undefined && (next.database_mode !== "local_socket" || !["reachable", "unavailable"].includes(next.database_reachability)) ||
      !/^phpmyadmin:[^@]+@sha256:[a-f0-9]{64}$/.test(next.image) ||
      next.https_candidates !== undefined && (!Array.isArray(next.https_candidates) || next.https_candidates.length > 32 ||
        next.https_candidates.some(site => !site || !/^[a-f0-9]{32}$/.test(site.site_id) || typeof site.domain !== "string" ||
          site.domain.length > 253 || !safeDomain.test(site.domain) || !Number.isSafeInteger(site.revision) || site.revision < 0 ||
          typeof site.panel_only !== "boolean")) ||
      next.php !== undefined && (!next.php || !/^\d{1,2}\.\d{1,2}\.\d{1,3}(?:[-+][A-Za-z0-9.+~-]{1,80})?$/.test(next.php.version) ||
        !Array.isArray(next.php.extensions) || next.php.extensions.length < 1 || next.php.extensions.length > 128 ||
        next.php.extensions.some((value, index, list) => typeof value !== "string" ||
          !/^[A-Za-z0-9][A-Za-z0-9_ .+-]{0,49}$/.test(value) || index > 0 && list[index - 1] >= value))) {
      throw new Error("phpMyAdmin 检查结果与当前项目不匹配");
    }
    report.value = next;
    probes.value=[{time:next.observed_at,elapsed:next.listener.elapsed_ms,code:next.listener.http_status,db:next.database_mode==='chosen_at_login'?'登录时指定':next.database_reachability==='reachable'?'已响应':next.database_reachability==='unavailable'?'未通过':'未采集'},...probes.value].slice(0,20)
    if (!next.https_candidates?.some(site => site.site_id === selectedHTTPS.value)) {
      selectedHTTPS.value = next.https_candidates?.[0]?.site_id ?? "";
    }
    if (props.movedSite && next.https_candidates?.some(site => site.site_id === props.movedSite && site.panel_only)) {
      selectedHTTPS.value = props.movedSite;
      tab.value = "access";
      await verifyHTTPS();
      if (current === request && HTTPSProof.value?.site_id === props.movedSite) HTTPSNotice.value = "已切换并核对 HTTPS 入口";
    }
  } catch (cause) {
    if (current === request) { report.value = undefined; error.value = (cause as Error).message; tab.value = 'service'; }
  } finally {
    if (current === request) loading.value = false;
  }
}

watch(() => props.project.id, () => {
  autoProbe.value = setupHTTPS.value = false;
  tunnelUser.value = extensionFilter.value = selectedHTTPS.value = "";
  tunnelPort.value = undefined;
  extensionGroup.value = undefined;
  probeFilter.value = "all";
  threshold.value = 500;
  probes.value=[];tunnelHost.value="";forwardedPort.value = undefined;
  tab.value = "service";
});
watch(() => props.project, () => { void refresh(); }, { immediate: true });
watch(selectedHTTPS, clearHTTPSProof, { flush: "sync" });
onBeforeUnmount(() => { stopProbes(); ++request; clearHTTPSProof(); });
</script>

<template>
  <el-dialog :model-value="true" :title="project.name + ' · phpMyAdmin 管理'"
    class="stack-console pma-console" width="min(760px, 94vw)" append-to-body @update:model-value="(value: boolean) => { if (!value) emit('close'); }">
    <ServiceWindow family="phpmyadmin" name="phpMyAdmin" :version="project.name" :tab="tab" :items="pmaPages" @select="tab=$event"
      :status="running?'运行中':project.state==='stopped'?'已停止':'待核对'" :healthy="running" :locked="changingHTTPS||loading">
      <template #tools>
       <el-button v-if="responding && tab!=='access'" :disabled="changingHTTPS || loading" type="primary" @click="tab='access'">访问入口</el-button>
       <el-button :loading="loading" :disabled="busy || changingHTTPS || (project.state !== undefined && !running)" @click="refresh">刷新检查</el-button>
      </template>
    <p v-if="loading" role="status">正在核对 phpMyAdmin 容器…</p>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <el-tabs v-model="tab">
      <el-tab-pane label="服务" name="service">
        <div v-if="report" class="pma-checks"><button v-for="item in checks" :key="item.name" @click="tab=item.target"><span>{{item.name}}</span><strong>{{item.value}}</strong></button></div>
        <ComposeServiceControls service-name="phpMyAdmin" impact="会中断当前的 phpMyAdmin 会话。"
          :project="project" :busy="busy" @service="value => emit('service', value)" @logs="emit('logs')" />
        <template v-if="report">
          <el-alert :title="status ? `HTTP ${status} · ${report.listener.elapsed_ms} ms` : '连接未响应'"
            :type="responding ? 'success' : 'warning'" :closable="false" />
          <el-alert v-if="report.database_reachability === 'unavailable'" title="本机 MySQL 中继未通过连接检查"
            type="warning" :closable="false" class="phpmyadmin-warning" />
          <dl class="phpmyadmin-access">
            <dt>服务器访问地址</dt><dd><code>http://127.0.0.1:{{ report.listener.port }}/</code></dd>
            <dt>数据库入口</dt><dd>{{ report.database_mode === 'local_socket' ? '云栈 MySQL 本机套接字' : '登录时填写数据库主机' }}</dd>
            <template v-if="report.database_mode === 'local_socket'">
              <dt>数据库连接检查</dt><dd>{{ report.database_reachability === 'reachable' ? 'MySQL 已响应' : report.database_reachability === 'unavailable' ? '未通过检查' : '未采集' }}</dd>
            </template>
            <dt>检查时间</dt><dd>{{ formatPanelDateTime(report.observed_at) }}</dd>
          </dl>
          <div class="svc-actions"><el-button @click="tab='diagnose'">查看响应记录</el-button>
          <el-button v-if="responding" @click="tab='security'">入口安全设置</el-button></div>
        </template>
      </el-tab-pane>
      <el-tab-pane v-if="report" label="访问" name="access">
        <el-alert v-if="!responding" title="服务器监听未通过检查" type="warning" :closable="false" />
        <template v-else>
          <p class="access-help">远程使用时，请把服务器的回环端口 {{ report.listener.port }} 转发到下方的本机端口。打开后用数据库账号登录。</p>
          <div class="phpmyadmin-forwarded-port">
            <el-input-number
              :model-value="localPort"
              :min="1"
              :max="65535"
              :precision="0"
              aria-label="phpMyAdmin 本机转发端口"
              @update:model-value="forwardedPort = $event"
            />
            <el-button v-if="forwardedPort !== undefined" link @click="forwardedPort = undefined">使用服务器端口</el-button>
          </div>
          <el-link v-if="browserURL" :href="browserURL" type="primary" target="_blank" rel="noopener noreferrer">
            打开本机访问地址
          </el-link>
          <details class="svc-tip"><summary>生成 SSH 本地转发命令</summary>
            <p>在使用浏览器的电脑上运行。使用已配置的 SSH 别名或服务器主机名，仅监听本机。</p>
            <div class="pma-tunnel">
              <label>SSH 主机名<el-input v-model="tunnelHost" maxlength="253" aria-label="SSH 主机名" placeholder="例如 db.example.com"/></label>
              <label>SSH 用户<el-input v-model="tunnelUser" maxlength="32" aria-label="SSH 用户" placeholder="使用本机配置"/></label>
              <label>SSH 端口<el-input-number v-model="tunnelPort" aria-label="SSH 端口" :min="1" :max="65535" :precision="0" :controls="false" placeholder="使用本机配置"/></label>
            </div>
            <template v-if="tunnelCommand">
              <textarea ref="commandBox" class="pma-command" rows="3" aria-label="本地转发命令" readonly :value="tunnelCommand"/>
              <div class="svc-actions"><el-button @click="copyForward">复制命令</el-button><span role="status">{{ copyStatus }}</span></div>
            </template>
            <p v-else-if="tunnelHost" role="alert">请核对 SSH 主机、用户和端口。</p>
          </details>
          <section v-if="report.https_candidates !== undefined" class="phpmyadmin-https" aria-label="HTTPS 访问">
            <h4>HTTPS 访问</h4>
            <el-alert v-if="HTTPSError" type="error" :title="HTTPSError" :closable="false" />
            <el-alert v-if="HTTPSNotice" type="success" :title="HTTPSNotice" :closable="false" />
            <template v-if="!report.https_candidates.length">
              <p>当前项目还没有专用 HTTPS 入口。</p>
              <PhpMyAdminPortalSetup v-if="setupHTTPS" :api="api" :project="project.id" :port="report.listener.port"
                @ready="portalCreated" @close="setupHTTPS = false" />
              <el-button v-else :disabled="!responding || busy" type="primary" @click="setupHTTPS = true">
                配置专用 HTTPS 入口
              </el-button>
            </template>
            <template v-else>
              <div class="phpmyadmin-forwarded-port">
                <el-select v-model="selectedHTTPS" aria-label="phpMyAdmin HTTPS 站点" :disabled="HTTPSLoading || changingHTTPS">
                  <el-option v-for="site in report.https_candidates" :key="site.site_id" :label="site.domain" :value="site.site_id" />
                </el-select>
                <el-button :loading="HTTPSLoading" :disabled="!selectedHTTPS || changingHTTPS" @click="verifyHTTPS">核对 HTTPS 入口</el-button>
              </div>
              <template v-if="HTTPSProof">
                <div class="phpmyadmin-verified-https">
                  <el-button :disabled="changingHTTPS || HTTPSLoading" @click="changeHTTPSPolicy">
                    {{ HTTPSProof.panel_only ? '恢复直接 HTTPS 访问' : '启用面板授权访问' }}
                  </el-button>
                  <el-link v-if="!HTTPSProof.panel_only" :href="'https://' + HTTPSProof.domain + '/'" type="primary" target="_blank" rel="noopener noreferrer">
                    打开 HTTPS 登录页
                  </el-link>
                  <el-button v-else type="primary" :loading="changingHTTPS" @click="createHTTPSLaunch">生成面板访问授权</el-button>
                  <el-link v-if="HTTPSLaunch" :href="HTTPSLaunch" type="primary" target="_blank" rel="noopener noreferrer">
                    打开 phpMyAdmin
                  </el-link>
                </div>
                <p class="phpmyadmin-verified-https">
                  <small>服务器已核对证书、反代和登录页 · {{ formatPanelDateTime(HTTPSProof.observed_at) }}</small>
                </p>
                <div v-if="HTTPSProof.panel_only" class="phpmyadmin-forwarded-port">
                  <el-button :disabled="changingHTTPS || HTTPSLoading" @click="readPortalRuntimes">检查可切换的 PHP 环境</el-button>
                  <label v-if="portalRuntimes?.length" class="phpmyadmin-runtime-choice">
                    <span>目标 PHP 环境</span>
                    <select v-model="runtimeTarget" :disabled="changingHTTPS">
                      <option value="" disabled>请选择</option>
                      <option v-for="item in portalRuntimes" :key="item.project_id" :value="item.project_id">
                        {{ item.name }} · PHP {{ item.php_version }}
                      </option>
                    </select>
                  </label>
                  <el-button v-if="runtimeTarget" type="primary" :disabled="changingHTTPS" @click="movePortalRuntime">切换运行环境</el-button>
                </div>
                <p v-if="portalRuntimes && !portalRuntimes.length">暂无连接到同一数据库的可选环境。可以从软件商店并行安装已签名的新版。</p>
              </template>
            </template>
          </section>
        </template>
      </el-tab-pane>
      <el-tab-pane v-if="report" label="PHP 运行时" name="runtime">
        <dl class="phpmyadmin-access">
          <dt>容器 PHP 版本</dt><dd>{{ report.php?.version || '当前无法读取' }}</dd>
          <dt>运行镜像</dt><dd><code>{{ report.image }}</code></dd>
        </dl>
        <p class="svc-tip">phpMyAdmin 使用容器内的 PHP，独立于网站 PHP-FPM。已启用面板授权的 HTTPS 入口可切换到同一数据库的其他兼容容器。</p>
        <div v-if="report.https_candidates?.length" class="svc-tools">
          <el-select aria-label="PHP 环境所属入口" :disabled="HTTPSLoading||changingHTTPS" v-model="selectedHTTPS"><el-option v-for="item in report.https_candidates" :key="item.site_id" :value="item.site_id" :label="item.domain"/></el-select>
          <el-button :loading="HTTPSLoading" :disabled="changingHTTPS||!responding" @click="verifyHTTPS">核对运行入口</el-button>
          <template v-if="HTTPSProof?.panel_only">
            <el-button :loading="changingHTTPS" @click="readPortalRuntimes">获取可用 PHP 版本</el-button>
            <el-select v-if="portalRuntimes?.length" v-model="runtimeTarget" aria-label="目标 PHP 环境" :disabled="changingHTTPS">
              <el-option v-for="item in portalRuntimes" :key="item.project_id" :label="item.name+' · PHP '+item.php_version" :value="item.project_id"/>
            </el-select>
            <el-button v-if="runtimeTarget" :loading="changingHTTPS" type="primary" @click="movePortalRuntime">切换版本</el-button>
            <p v-if="portalRuntimes && !portalRuntimes.length">未发现使用同一数据库的其他兼容容器。</p>
          </template>
          <el-button v-else-if="HTTPSProof" @click="tab='security'">配置面板授权</el-button>
        </div>
        <div v-else-if="report.https_candidates" class="svc-tools"><el-button @click="tab='access'">先配置 HTTPS 入口</el-button></div>
        <el-alert v-if="HTTPSError" type="error" :title="HTTPSError" :closable="false" />
        <template v-if="report.php">
          <nav class="svc-filter" aria-label="容器扩展分类">
            <button type="button" :aria-pressed="!extensionGroup" @click="extensionGroup=undefined">全部 {{ report.php.extensions.length }}</button>
            <button v-for="(_,group) in extensionGroups" :key="group" type="button" :aria-pressed="extensionGroup===group" @click="extensionGroup=group">{{group}}</button>
          </nav>
          <el-input aria-label="筛选容器扩展" v-model="extensionFilter" placeholder="查找已加载扩展" clearable/>
          <p v-if="!extensions.length">没有匹配的扩展 <el-button link @click="extensionFilter='';extensionGroup=undefined">清除筛选</el-button></p>
        </template>
        <div v-if="report.php" class="phpmyadmin-extensions" aria-label="容器 PHP 已加载扩展">
          <el-tag v-for="name in extensions" :key="name" type="info" effect="plain">{{ name }}</el-tag>
        </div>
      </el-tab-pane>
      <el-tab-pane v-if="report" label="安全设置" name="security">
        <div class="svc-kpis">
          <div>回环访问端口<strong>{{ report.listener.port }}</strong></div>
          <div>HTTPS 入口<strong>{{report.https_candidates?.length??'未采集'}}</strong></div>
          <div>面板授权入口<strong>{{report.https_candidates?.filter(v=>v.panel_only).length??'未采集'}}</strong></div>
        </div>
        <h4>HTTPS 与访问授权</h4>
        <template v-if="report.https_candidates?.length">
          <div v-for="site in report.https_candidates" :key="site.site_id" class="pma-route">
            <div><strong>{{site.domain}}</strong><br>
              <span>{{site.panel_only ? '面板授权后登录' : '直接访问登录页'}}</span>
            </div>
            <span>{{HTTPSProof?.site_id === site.site_id ? '证书与入口已核对' : '待核对'}}</span>
            <el-button :loading="HTTPSLoading && selectedHTTPS === site.site_id" :disabled="changingHTTPS || HTTPSLoading || !responding"
              @click="selectedHTTPS = site.site_id; verifyHTTPS()">检查证书与入口</el-button>
          </div>
        </template>
        <div v-else-if="report.https_candidates" class="svc-tools">
          <span>尚未配置 HTTPS 入口</span>
          <el-button :disabled="busy || !responding" type="primary" plain @click="tab='access'; setupHTTPS=true">配置专用 HTTPS 入口</el-button>
        </div>
        <p v-else>未取得 HTTPS 入口清单</p>
        <div v-if="HTTPSProof" class="svc-tools">
         <span>{{ HTTPSProof.domain }} · {{formatPanelDateTime(HTTPSProof.observed_at)}}</span>
         <el-button :disabled="changingHTTPS||HTTPSLoading" @click="changeHTTPSPolicy">{{HTTPSProof.panel_only?'恢复直接 HTTPS 访问':'要求面板授权'}}</el-button>
        </div>
        <el-alert v-if="HTTPSError" :title="HTTPSError" type="error" :closable="false"/>
        <el-alert v-if="HTTPSNotice" :title="HTTPSNotice" type="success" :closable="false"/>
        <div class="svc-actions"><el-button @click="tab='diagnose'">核对数据库连接</el-button></div>
        <dl class="phpmyadmin-access">
          <dt>容器监听范围</dt><dd>仅服务器回环接口</dd>
          <dt>自选数据库主机</dt><dd>{{ report.database_mode === 'local_socket' ? '已关闭' : '已启用' }}</dd>
          <template v-if="report.database_mode === 'local_socket'">
            <dt>数据库套接字挂载</dt><dd>已核对为只读</dd>
          </template>
          <dt>浏览器访问</dt><dd>通过 phpMyAdmin 完成数据库账号认证</dd>
        </dl>
      </el-tab-pane>
      <el-tab-pane name="diagnose" label="连接诊断">
        <div class="svc-kpis">
         <div>最近 5 次 HTTP<strong>{{lastFive.filter(x=>x.code>=200&&x.code<400).length}} / {{lastFive.length}} 正常</strong></div>
         <div>最近响应耗时<strong>{{report ? report.listener.elapsed_ms + " ms" : "—"}}</strong></div>
         <div>成功响应均值<strong>{{latency ? latency.mean + " ms" : "—"}}</strong></div>
         <div>成功响应 P95<strong>{{latency ? latency.p95 + " ms" : "—"}}</strong></div>
         <div>成功响应峰值<strong>{{latency ? latency.peak + " ms" : "—"}}</strong></div>
         <div>数据库连接<strong>{{probes[0]?.db || '未采集'}}</strong></div>
        </div>
        <div class="svc-tools">
          <el-checkbox v-model="autoProbe">每 10 秒检查</el-checkbox>
          <el-button :disabled="!displayed.length" @click="downloadChecks">导出检查记录</el-button>
          <span>本次会话 {{probes.length}} / 20 条</span>
        </div>
        <p class="svc-tip">隐藏页面时暂停采样，离开诊断页后停止。耗时统计取本次会话最近 20 次检查中的成功响应，数据库连通性单独记录。</p>
        <MetricStrip v-if="latencySeries.length > 1" title="phpMyAdmin" :columns="[['成功响应耗时', 'ms']]" :samples="latencySeries"/>
        <nav class="svc-filter" aria-label="连接诊断筛选">
          <button v-for="[key,label,items] in probeFilters" type="button" :key="key" :aria-pressed="probeFilter===key" @click="probeFilter=key">{{label}} {{items.length}}</button>
        </nav>
        <div class="svc-tools" v-if="probeFilter==='slow'">
          <span>成功响应耗时 ≥</span>
          <el-input-number aria-label="慢响应阈值毫秒" v-model="threshold" :min="1" :max="600000" :precision="0" :step="100"/> ms
        </div>
        <el-table :data="displayed" empty-text="没有匹配的检查记录"><el-table-column label="检查时间" min-width="175"><template #default="{row}">{{formatPanelDateTime(row.time)}}</template></el-table-column><el-table-column label="HTTP" min-width="95"><template #default="{row}"><span :class="{'pma-error':failedHTTP(row)}">{{row.code||'未响应'}}</span></template></el-table-column><el-table-column prop="elapsed" label="耗时 (ms)" min-width="116" sortable/><el-table-column prop="db" label="数据库" min-width="117"/></el-table>
      </el-tab-pane>
    </el-tabs>
    </ServiceWindow>
  </el-dialog>
</template>

<style scoped>
.pma-error {color:var(--el-color-danger);font-weight:600}
.pma-route { display:grid; grid-template-columns:minmax(0,1fr) auto auto; align-items:center; gap:14px; padding:10px 0; border-bottom:1px solid var(--line); }
.pma-route span {color:var(--mute)}
.pma-tunnel { display:grid; grid-template-columns:2fr 1fr 1fr; gap:10px; margin-bottom:8px; }
.pma-tunnel label {display:grid;gap:4px;min-width:0}
.pma-tunnel :deep(.el-input-number) {width:100%}
.pma-command {box-sizing:border-box;width:100%;padding:10px;color:var(--ink);border:1px solid var(--line);background:var(--soft);font:13px/1.5 ui-monospace,monospace;resize:vertical;}
@media(max-width:760px){
 .pma-route,.pma-tunnel{grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:8px}
 .pma-route > div,.pma-tunnel label:first-child{grid-column:1/-1}
}

.phpmyadmin-access { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 12px 16px; }
.phpmyadmin-access dt, .access-help { color: var(--el-text-color-secondary); }
.phpmyadmin-access dd { margin: 0; overflow-wrap: anywhere; }
.phpmyadmin-warning { margin-top: 10px; }
.phpmyadmin-forwarded-port { display: flex; flex-wrap: wrap; gap: 10px; margin-block: 12px; }
.phpmyadmin-https { margin-top: 16px; padding-top: 4px; border-top: 1px solid var(--el-border-color-lighter); }
.phpmyadmin-https .el-select { width: min(100%, 300px); }
.phpmyadmin-runtime-choice { display: inline-flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.phpmyadmin-runtime-choice select {
  max-width: 100%;
  min-height: 32px;
  padding: 0 8px;
  border: 1px solid var(--el-border-color);
  border-radius: var(--el-border-radius-base);
  color: var(--el-text-color-regular);
  background: var(--el-fill-color-blank);
}
.phpmyadmin-verified-https { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-top: 8px; }
.phpmyadmin-https p, .phpmyadmin-verified-https small { color: var(--el-text-color-secondary); }
.phpmyadmin-extensions { display: flex; flex-wrap: wrap; gap: 8px; }
@media (max-width: 480px) {
  .phpmyadmin-access { grid-template-columns: minmax(0, 1fr); gap: 5px; }
  .phpmyadmin-access dd + dt { margin-top: 9px; }
}
</style>
