<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";
import ComposeServiceControls from "./ComposeServiceControls.vue";
import OpenLiteSpeedSites from "./OpenLiteSpeedSites.vue";

type TLS = { protocol: "TLS 1.2" | "TLS 1.3"; certificate_sha256: string; not_before: string; not_after: string };
type Listener = { port: number; http_status: number; elapsed_ms: number; tls?: TLS };
type ConfigReport = { project_id: string; observed_at: string; exit_code: number; errors: number; warnings: number };
type PHPInfo = { project_id: string; observed_at: string; version: string; extensions: string[] };
type ListenerReport = { project_id: string; observed_at: string; website: Listener; webadmin: Listener };

const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  project: { id: string; name: string; template_id?: string; state?: string };
  busy?: boolean;
  canReadConfiguration?: boolean;
}>();
const emit = defineEmits<{ close: []; service: [action: "start" | "stop" | "restart"]; logs: [] }>();
const available = computed(() => !props.project.state || props.project.state === "running");
const activeTab = ref(available.value ? "sites" : "service");
const loading = ref(false);
const report = ref<ListenerReport>();
const error = ref("");
let sequence = 0;
let configSequence = 0;
const configResult = ref<ConfigReport>();
const configError = ref("");
const checkingConfig = ref(false);
const phpInfo = ref<PHPInfo>();
const phpError = ref("");
const loadingPHP = ref(false);
let phpSequence = 0;

async function refreshPHP() {
  if (!available.value || loadingPHP.value) return;
  const ticket = ++phpSequence;
  loadingPHP.value = true;
  phpError.value = "";
  phpInfo.value = undefined;
  try {
    const result = await props.api<PHPInfo>(`/docker/projects/${props.project.id}/openlitespeed-php`);
    if (ticket !== phpSequence) return;
    if (result.project_id !== props.project.id || !/^8\.3\.\d{1,3}$/.test(result.version) ||
        !Number.isFinite(Date.parse(result.observed_at)) || !Array.isArray(result.extensions) ||
        !result.extensions.length || result.extensions.length > 128 ||
        result.extensions.some(name => !/^[a-zA-Z0-9][a-zA-Z0-9_. +()-]{0,79}$/.test(name))) {
      throw new Error("OpenLiteSpeed PHP 清单无法核对");
    }
    phpInfo.value = result;
  } catch (cause) {
    if (ticket === phpSequence) phpError.value = cause instanceof Error ? cause.message : "OpenLiteSpeed PHP 检查失败";
  } finally {
    if (ticket === phpSequence) loadingPHP.value = false;
  }
}

async function checkConfig() {
  if (!available.value || checkingConfig.value) return;
  const ticket = ++configSequence;
  checkingConfig.value = true;
  configError.value = "";
  configResult.value = undefined;
  try {
    const result = await props.api<ConfigReport>(`/docker/projects/${props.project.id}/openlitespeed-config-check`, "POST");
    if (ticket !== configSequence) return;
    if (result.project_id !== props.project.id || ![0, 1, 2].includes(result.exit_code) || !Number.isFinite(Date.parse(result.observed_at)) ||
        ![result.errors, result.warnings].every(count => Number.isSafeInteger(count) && count >= 0)) {
      throw new Error("OpenLiteSpeed 配置检查结果无法核对");
    }
    configResult.value = result;
  } catch (cause) {
    if (ticket === configSequence) configError.value = cause instanceof Error ? cause.message : "OpenLiteSpeed 配置检查失败";
  } finally {
    if (ticket === configSequence) checkingConfig.value = false;
  }
}

const listeners = computed(() => report.value ? [
  { name: "网站", protocol: "HTTP", ...report.value.website },
  { name: "WebAdmin", protocol: "HTTPS", ...report.value.webadmin },
] : []);

function validListener(value: Listener) {
  return value && Number.isInteger(value.port) && value.port >= 1024 && value.port <= 65535 &&
    Number.isInteger(value.elapsed_ms) && value.elapsed_ms >= 0 &&
    Number.isInteger(value.http_status) && (value.http_status === 0 || value.http_status >= 200 && value.http_status <= 599);
}

const certificate = computed(() => report.value?.webadmin.tls);
const certificateState = computed(() => {
  const snapshot = report.value, tls = certificate.value;
  if (!snapshot || !tls) return "";
  const sampled = Date.parse(snapshot.observed_at);
  if (sampled < Date.parse(tls.not_before)) return "待生效";
  return sampled >= Date.parse(tls.not_after) ? "已过期" : "有效期内";
});

function validTLS(tls: TLS | undefined, httpStatus: number) {
  return tls === undefined || httpStatus !== 0 && tls && ["TLS 1.2", "TLS 1.3"].includes(tls.protocol) &&
    /^[a-f0-9]{64}$/.test(tls.certificate_sha256) && Date.parse(tls.not_before) < Date.parse(tls.not_after);
}

function listenerState(status: number) {
  if (status === 0) return { label: "无响应", type: "danger" as const };
  if (status >= 500) return { label: "服务异常", type: "danger" as const };
  if (status >= 400) return { label: "请求受限或页面不可用", type: "warning" as const };
  return { label: "有响应", type: "success" as const };
}

async function refresh() {
  if (!available.value || loading.value) return;
  const ticket = ++sequence;
  loading.value = true;
  error.value = "";
  report.value = undefined;
  try {
    const next = await props.api<ListenerReport>(`/docker/projects/${props.project.id}/openlitespeed-listeners`);
    if (ticket !== sequence) return;
    if (next.project_id !== props.project.id || !Number.isFinite(Date.parse(next.observed_at)) ||
      !validListener(next.website) || !validListener(next.webadmin) || next.webadmin.port !== next.website.port + 1 ||
      next.website.tls !== undefined || !validTLS(next.webadmin.tls, next.webadmin.http_status)) {
      throw new Error("OpenLiteSpeed 监听检查结果无法核对");
    }
    report.value = next;
  } catch (cause) {
    if (sequence === ticket) error.value = cause instanceof Error ? cause.message : "OpenLiteSpeed 监听检查失败";
  } finally {
    if (sequence === ticket) loading.value = false;
  }
}

watch(activeTab, tab => {
  if (tab === "listeners" && !report.value && !loading.value) void refresh();
});
watch(available, running => {
  if (running) return;
  sequence++; configSequence++; phpSequence++;
  loading.value = checkingConfig.value = loadingPHP.value = false;
  report.value = configResult.value = phpInfo.value = undefined;
  error.value = configError.value = phpError.value = "";
  activeTab.value = "service";
});
onBeforeUnmount(() => { sequence++; configSequence++; phpSequence++; });
</script>

<template>
  <el-dialog :model-value="true" :title="project.name + ' · OpenLiteSpeed 管理'" width="min(840px, 94vw)"
    append-to-body @update:model-value="(value: boolean) => { if (!value) emit('close'); }">
    <el-tabs v-model="activeTab">
      <el-tab-pane v-if="project.state" label="服务" name="service">
        <ComposeServiceControls service-name="OpenLiteSpeed" impact="会中断当前网站连接。"
          :project="project" :busy="busy" @service="value => emit('service', value)" @logs="emit('logs')" />
      </el-tab-pane>
      <el-tab-pane v-if="available" label="网站配置" name="sites">
        <OpenLiteSpeedSites :api="api" :project-id="project.id" :can-read-configuration="canReadConfiguration === true && activeTab === 'sites'" />
      </el-tab-pane>
      <el-tab-pane v-if="available" label="监听与证书" name="listeners" lazy>
        <el-button :loading="loading" @click="refresh">检查监听</el-button>
        <el-alert v-if="error" role="alert" type="error" :closable="false" :title="error" />
        <p v-if="loading" role="status">正在检查网站和 WebAdmin…</p>
        <template v-if="report">
          <p role="status">检查时间 {{ formatPanelDateTime(report.observed_at) }}</p>
          <div class="listeners-overflow">
            <table aria-label="OpenLiteSpeed 监听检查">
              <thead><tr><th scope="col">服务</th><th scope="col">服务器回环地址</th><th scope="col">检查结果</th><th scope="col">耗时</th></tr></thead>
              <tbody><tr v-for="row in listeners" :key="row.name">
                <th scope="row">{{ row.name }} <small>{{ row.protocol }}</small></th>
                <td><code>127.0.0.1:{{ row.port }}</code></td>
                <td>
                  <el-tag size="small" :type="listenerState(row.http_status).type">{{ listenerState(row.http_status).label }}</el-tag>
                  <small v-if="row.http_status">HTTP {{ row.http_status }}</small>
                </td>
                <td>{{ row.elapsed_ms }} ms</td>
              </tr></tbody>
            </table>
          </div>
          <dl v-if="certificate" aria-label="WebAdmin 证书" class="listeners-certificate">
            <dt>协商协议</dt><dd>{{ certificate.protocol }}</dd>
            <dt>证书状态</dt><dd>{{ certificateState }}</dd>
            <dt>到期时间</dt><dd>{{ formatPanelDateTime(certificate.not_after) }}</dd>
            <dt>证书 SHA-256</dt><dd><code>{{ certificate.certificate_sha256 }}</code></dd>
          </dl>
        </template>
      </el-tab-pane>
      <el-tab-pane v-if="available" label="配置诊断" name="config" lazy>
        <section aria-label="OpenLiteSpeed 配置检查" class="ols-diagnostic-controls">
          <div><el-button :loading="checkingConfig" @click="checkConfig">检查配置</el-button></div>
          <el-alert v-if="configResult" :type="configResult.errors || configResult.warnings || configResult.exit_code ? 'warning' : 'info'" :closable="false"
            :title="`原生检查返回码 ${configResult.exit_code} · ${configResult.errors} 条错误 · ${configResult.warnings} 条警告`"
            :description="formatPanelDateTime(configResult.observed_at) + ' · 请结合服务日志和实际监听结果核对配置。'" />
          <el-alert v-if="configError" role="alert" type="error" :title="configError" :closable="false" />
        </section>
      </el-tab-pane>
      <el-tab-pane v-if="available && project.template_id === 'openlitespeed-194-php8337'" label="PHP 运行时" name="php" lazy>
        <section class="listeners-php" aria-label="OpenLiteSpeed PHP 运行时">
          <header><el-button :loading="loadingPHP" @click="refreshPHP">读取 PHP 扩展</el-button></header>
          <el-alert v-if="phpError" role="alert" type="error" :closable="false" :title="phpError" />
          <template v-if="phpInfo">
            <p>LSAPI {{ phpInfo.version }} · PHP CLI 加载 {{ phpInfo.extensions.length }} 个扩展</p>
            <ul aria-label="已加载的 PHP CLI 扩展"><li v-for="name in phpInfo.extensions" :key="name"><code>{{ name }}</code></li></ul>
          </template>
        </section>
      </el-tab-pane>
    </el-tabs>
    <template #footer>
      <el-button @click="emit('close')">关闭</el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.listeners-overflow { overflow-x: auto; margin: 12px 0; }
.listeners-overflow table { border-collapse: collapse; width: 100%; min-width: 500px; text-align: left; }
.listeners-overflow th, .listeners-overflow td { padding: 8px 10px; border-bottom: 1px solid var(--el-border-color-lighter); }
.listeners-overflow small { display: block; font-weight: normal; color: var(--el-text-color-secondary); }
.listeners-overflow td { font-variant-numeric: tabular-nums; }
.listeners-certificate { display: grid; grid-template-columns: max-content minmax(0,1fr); gap: 8px 12px; }
.listeners-certificate dd { margin: 0; overflow-wrap: anywhere; }
.ols-diagnostic-controls { display: grid; gap: 12px; }
.listeners-php { margin-top: 4px; }
.listeners-php header, .listeners-php ul { display: flex; gap: 8px; flex-wrap: wrap; }
.listeners-php header { justify-content: space-between; align-items: center; }
.listeners-php ul { padding: 0; list-style: none; }
.listeners-php li { padding: 2px 8px; border-radius: 4px; background: var(--el-fill-color-light); }
</style>
