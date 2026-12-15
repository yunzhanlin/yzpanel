<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { openLiteSpeedParameters } from "./openLiteSpeedParameters";
import { formatPanelDateTime } from "./panelTime";

interface Binding { listener: string; domains: string[] }
interface Site { name: string; bindings: Binding[] }
interface PHPOverrides {
  memory_mib: number | null;
  max_execution_seconds: number | null;
  upload_max_filesize?: string | null;
  post_max_size?: string | null;
  max_input_vars?: number | null;
  max_file_uploads?: number | null;
}
interface LogRolling { kind: LogKind; size: string; keep_days?: number; compress_archive?: boolean }
interface SiteReport {
  project_id: string;
  observed_at: string;
  selected?: string;
  partial: boolean;
  pending_site?: string;
  rewrite_editable?: boolean;
  php_overrides?: PHPOverrides;
  log_rolling?: LogRolling[];
  php_editable?: boolean;
  upload_limits_unverified?: boolean;
  input_limits_unverified?: boolean;
  sites: Site[];
  rewrite?: { enabled: boolean | null; auto_load_htaccess: boolean | null; partial: boolean; context_rewrite_files?: number };
}

interface RewriteResult {
  project_id: string;
  site: string;
  before_php?: PHPOverrides;
  before_log_rolling?: LogRolling;
  after_log_rolling?: LogRolling;
  after_php?: PHPOverrides;
  before: { enabled: boolean | null; auto_load_htaccess: boolean | null };
  after: { enabled: boolean | null; auto_load_htaccess: boolean | null };
  current_sha256: string;
  next_sha256: string;
  state: "preview" | "applied" | "unchanged" | "restored";
}

type LogKind = "access" | "error";
interface SiteLog {
  project_id: string;
  site: string;
  kind: LogKind;
  state: "ready" | "inherited" | "pending";
  content: string;
  truncated: boolean;
}

interface Configuration {
  project_id: string;
  site: string;
  path: string;
  content: string;
  sha256: string;
}

const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  projectId: string;
  canReadConfiguration: boolean;
}>();
const configuration = ref<Configuration>();
const mainParameters = computed(() => configuration.value?.site === ""
  ? openLiteSpeedParameters(configuration.value.content) : []);
const configurationError = ref("");
const readingConfiguration = ref(false);
let configurationSequence = 0;
const logSite = ref("");
const logKind = ref<LogKind>("access");
const log = ref<SiteLog>();
const logError = ref("");
const readingLog = ref(false);
let logSequence = 0;
const busy = ref(false);
const error = ref("");
const report = ref<SiteReport>();
let sequence = 0;
const rewrite = ref<"keep" | "enable" | "disable">("keep");
const htaccess = ref<"keep" | "enable" | "disable">("keep");
const preview = ref<RewriteResult>();
const logRollingKind = ref<LogKind>("access");
const logRollingSize = ref("");
const logKeepDays = ref<number>();
const logCompressArchive = ref<boolean>();
const currentLogRolling = computed(() => report.value?.log_rolling?.find(row => row.kind === logRollingKind.value));
const logRollingChange = computed<LogRolling | undefined>(() => {
  const current = currentLogRolling.value;
  const size = logRollingSize.value;
  if (!current || !/^(?:0|[1-9][0-9]{0,11}[KMG]?)$/i.test(size)) return;
  const unit = size.slice(-1).toUpperCase();
  const scale = unit === "K" ? 1024 : unit === "M" ? 1024 ** 2 : unit === "G" ? 1024 ** 3 : 1;
  const bytes = Number.parseInt(size, 10) * scale;
  if (size !== "0" && (bytes < 1024 ** 2 || bytes > 1024 ** 3)) return;
  const days = logKeepDays.value;
  if (current.keep_days !== undefined && (days === undefined || !Number.isInteger(days) || days < 0 || days > 3650)) return;
  const keep_days = current.keep_days === days ? undefined : days;
  const compress_archive = current.compress_archive === logCompressArchive.value ? undefined : logCompressArchive.value;
  if (size !== current.size || keep_days !== undefined || compress_archive !== undefined) {
    return { kind: current.kind, size, keep_days, compress_archive };
  }
});
function chooseLogRolling(kind: LogKind) {
  logRollingKind.value = kind;
  logRollingSize.value = currentLogRolling.value?.size ?? "";
  logKeepDays.value = currentLogRolling.value?.keep_days;
  logCompressArchive.value = currentLogRolling.value?.compress_archive;
}
const phpMemory = ref<number>();
const phpExecution = ref<number>();
const phpUploadSize = ref("");
const phpPostSize = ref("");
const phpInputVars = ref<number>();
const phpUploadCount = ref<number>();
const PHPSize = /^(?:0|[1-9][0-9]{0,11})[KMG]?$/i;
const phpChange = computed(() => {
  const original = report.value?.php_overrides;
  if (!original || !report.value?.php_editable || phpMemory.value === undefined || phpExecution.value === undefined) return;
  const memory = phpMemory.value, execution = phpExecution.value;
  if (!Number.isInteger(memory) || !Number.isInteger(execution) ||
      memory !== 0 && (memory < 16 || memory > 4096) || execution < 0 || execution > 600) return;
  const memory_mib = memory === (original.memory_mib ?? 0) ? undefined : memory;
  const max_execution_seconds = execution === (original.max_execution_seconds ?? 0) ? undefined : execution;
  const upload_max_filesize = report.value.upload_limits_unverified || phpUploadSize.value === (original.upload_max_filesize ?? "") ? undefined : phpUploadSize.value;
  const post_max_size = report.value.upload_limits_unverified || phpPostSize.value === (original.post_max_size ?? "") ? undefined : phpPostSize.value;
  if ([upload_max_filesize, post_max_size].some(value => value && !PHPSize.test(value))) return;
  const vars = phpInputVars.value, uploads = phpUploadCount.value;
  if (!report.value.input_limits_unverified &&
      (vars === undefined || !Number.isInteger(vars) || vars < -1 || vars > 100000 ||
       uploads === undefined || !Number.isInteger(uploads) || uploads < -1 || uploads > 1024)) return;
  const max_input_vars = report.value.input_limits_unverified || vars === (original.max_input_vars ?? -1) ? undefined : vars;
  const max_file_uploads = report.value.input_limits_unverified || uploads === (original.max_file_uploads ?? -1) ? undefined : uploads;
  const change = { memory_mib, max_execution_seconds, upload_max_filesize, post_max_size, max_input_vars, max_file_uploads };
  if (Object.values(change).some(value => value !== undefined)) return change;
});
const notice = ref("");
const canPreview = computed(() => !!report.value?.selected && (rewrite.value !== "keep" || htaccess.value !== "keep"));
watch([rewrite, htaccess, phpMemory, phpExecution, phpUploadSize, phpPostSize, phpInputVars, phpUploadCount, logRollingKind, logRollingSize, logKeepDays, logCompressArchive], () => { preview.value = undefined; }, { flush: "sync" });

async function readSites(selected = "", preserveNotice = false) {
  const ticket = ++sequence;
  busy.value = true;
  preview.value = undefined;
  rewrite.value = "keep";
  htaccess.value = "keep";
  if (!preserveNotice) notice.value = "";
  error.value = "";
  report.value = undefined;
  try {
    const query = selected ? "?site=" + encodeURIComponent(selected) : "";
    const result = await props.api<SiteReport>(`/docker/projects/${props.projectId}/openlitespeed-sites${query}`);
    if (ticket !== sequence) return;
    if (result.project_id !== props.projectId || (result.selected ?? "") !== selected ||
        !Number.isFinite(Date.parse(result.observed_at)) || !Array.isArray(result.sites) || typeof result.partial !== "boolean" ||
        selected && !result.sites.some(site => site.name === selected)) {
      throw new Error("OpenLiteSpeed 网站配置清单无法核对");
    }
    report.value = result;
    chooseLogRolling(result.log_rolling?.find(row => row.kind === logRollingKind.value)?.kind ?? result.log_rolling?.[0]?.kind ?? "access");
    phpMemory.value = result.php_overrides ? result.php_overrides.memory_mib ?? 0 : undefined;
    phpExecution.value = result.php_overrides ? result.php_overrides.max_execution_seconds ?? 0 : undefined;
    phpUploadSize.value = result.php_overrides?.upload_max_filesize ?? "";
    phpPostSize.value = result.php_overrides?.post_max_size ?? "";
    phpInputVars.value = result.php_overrides?.max_input_vars ?? -1;
    phpUploadCount.value = result.php_overrides?.max_file_uploads ?? -1;
  } catch (cause) {
    if (ticket === sequence) error.value = cause instanceof Error ? cause.message : "无法读取网站配置";
  } finally {
    if (ticket === sequence) busy.value = false;
  }
}

async function changeRewrite(action: "preview" | "apply" | "recover", target: "rewrite" | "php" | "log" = "rewrite") {
  const php = target === "php", log = target === "log";
  const logChange = logRollingChange.value;
  const site = report.value?.selected;
  const reviewed = preview.value;
  if (!site || busy.value || php && !phpChange.value || log && !logChange ||
      action === "apply" && (!reviewed || Boolean(reviewed.after_php) !== php || Boolean(reviewed.after_log_rolling) !== log)) return;
  const ticket = ++sequence;
  busy.value = true;
  error.value = "";
  notice.value = "";
  try {
    const body = action === "recover" ? { site } : {
      site,
      ...(php ? { php: phpChange.value } : log ? { log_rolling: logChange } : {
        enabled: rewrite.value === "keep" ? undefined : rewrite.value === "enable",
        auto_load_htaccess: htaccess.value === "keep" ? undefined : htaccess.value === "enable",
      }),
      ...(action === "apply" ? {
        expected_sha256: reviewed?.current_sha256,
        expected_candidate_sha256: reviewed?.next_sha256,
      } : {}),
    };
    const result = await props.api<RewriteResult>(`/docker/projects/${props.projectId}/openlitespeed-rewrite/${action}`, "POST", body);
    if (ticket !== sequence) return;
    if (result.project_id !== props.projectId || result.site !== site ||
        php && (!result.before_php || !result.after_php) ||
        log && (!result.before_log_rolling || result.before_log_rolling.kind !== logChange?.kind ||
          result.after_log_rolling?.kind !== logChange?.kind || result.after_log_rolling?.size !== logChange?.size ||
          logChange?.keep_days !== undefined && result.after_log_rolling.keep_days !== logChange.keep_days ||
          logChange?.compress_archive !== undefined && result.after_log_rolling.compress_archive !== logChange.compress_archive) ||
        (action === "preview" && result.state !== "preview") ||
        (action === "apply" && result.state !== "applied" && result.state !== "unchanged") ||
        (action === "recover" && result.state !== "restored")) {
      throw new Error("配置回执与所选网站不符");
    }
    if (action === "preview") {
      preview.value = result;
    } else {
      notice.value = result.state === "restored" ? "原配置已恢复并重载" :
        result.state === "unchanged" ? "配置与预览相同" :
          php ? "PHP 设置已保存，PHP 工作进程将在下次请求时重新加载" :
          log ? "日志轮转配置已保存，已确认重载和网站响应" : "重写设置已保存，已确认重载和网站响应";
      await readSites(site, true);
    }
  } catch (cause) {
    if (ticket === sequence) {
      preview.value = undefined;
      const message = cause instanceof Error ? cause.message : "OpenLiteSpeed 配置操作未完成";
      if (action !== "preview") {
        await readSites(site, true);
      }
      if (report.value?.selected === site) error.value = message;
    }
  } finally {
    if (ticket === sequence) busy.value = false;
  }
}

const parameterLimits: Record<string, [number, number]> = {
  enableGzipCompress: [0, 1], gzipCompressLevel: [1, 9], rollingSize: [1, 1024],
  maxConnections: [1, 100000], maxSSLConnections: [1, 100000],
  connTimeout: [1, 3600], maxKeepAliveReq: [1, 100000],
};
type ParameterRow = (typeof mainParameters.value)[number];
interface ParameterReceipt {
  project_id: string; site: string; state: string; previous_value: string;
  parameter?: { name: string; value: string };
  current_sha256: string; next_sha256: string;
}
const editing = ref<ParameterRow>();
const parameterValue = ref<number>();
const parameterPreview = ref<ParameterReceipt>();
const parameterPending = ref(false);
const parameterNotice = ref("");
const parameterError = ref("");
watch(parameterValue, () => { parameterPreview.value = undefined; }, { flush: "sync" });
function selectParameter(row?: ParameterRow) {
  editing.value = row;
  parameterValue.value = row ? parseInt(row.value, 10) : undefined;
  parameterPreview.value = undefined;
  parameterNotice.value = parameterError.value = "";
}
async function changeParameter(action: "preview" | "apply" | "recover") {
  if (parameterPending.value || !props.canReadConfiguration || readingConfiguration.value || busy.value) return;
  const row = editing.value;
  const reviewed = parameterPreview.value;
  const project = props.projectId;
  const ticket = configurationSequence;
  const recovery = action === "recover";
  const parameter = row && { name: row.name, value: String(parameterValue.value) + (row.name === "rollingSize" ? "M" : "") };
  if (!recovery && (!row || !parameter || !Number.isInteger(parameterValue.value) || parameter.value === row.value)) return;
  if (action === "apply" && !reviewed) return;
  parameterPending.value = true;
  parameterNotice.value = parameterError.value = "";
  try {
    const result = await props.api<ParameterReceipt>(`/docker/projects/${project}/openlitespeed-rewrite/${action}`, "POST", {
      site: "@server",
      ...(!recovery && { parameter }),
      ...(action === "apply" && { expected_sha256: reviewed?.current_sha256, expected_candidate_sha256: reviewed?.next_sha256 }),
    });
    if (ticket !== configurationSequence) return;
    if (result.project_id !== project || result.site !== "@server" ||
        result.state !== ({preview:"preview", apply:"applied", recover:"restored"})[action] ||
        (!recovery && (result.previous_value !== row?.value || result.parameter?.name !== parameter?.name ||
          result.parameter?.value !== parameter?.value || result.current_sha256 !== configuration.value?.sha256 ||
          !/^[a-f0-9]{64}$/.test(result.next_sha256) || (reviewed && reviewed.next_sha256 !== result.next_sha256)))) {
      throw Error("变更回执与当前配置不一致，请刷新核对");
    }
    if (action === "preview") { parameterPreview.value = result; return; }
    if (recovery) await readSites();
    if (ticket !== configurationSequence) return;
    await readConfiguration();
    if (project !== props.projectId || !props.canReadConfiguration || configurationSequence !== ticket + 1) return;
    if (!configuration.value || (!recovery && configuration.value.sha256 !== result.next_sha256)) {
      parameterError.value = "操作已返回，主配置回读未通过，请刷新核对";
      return;
    }
    parameterNotice.value = recovery ? "已恢复原配置并重载" : "主配置已更新，重载和文件回读通过";
  } catch (cause) {
    if (ticket !== configurationSequence) return;
    parameterPreview.value = undefined;
    parameterError.value = cause instanceof Error ? cause.message : "参数操作失败，请刷新核对";
  } finally {
    parameterPending.value = false;
  }
}

function clearConfiguration() {
  selectParameter();
  configurationSequence++;
  configuration.value = undefined;
  configurationError.value = "";
  readingConfiguration.value = false;
}

async function readConfiguration(site = "") {
  if (!props.canReadConfiguration || readingConfiguration.value) return;
  selectParameter();
  const ticket = ++configurationSequence;
  const project = props.projectId;
  configuration.value = undefined;
  configurationError.value = "";
  readingConfiguration.value = true;
  try {
    const query = site ? "?site=" + encodeURIComponent(site) : "";
    const result = await props.api<Configuration>(`/docker/projects/${project}/openlitespeed-configuration${query}`);
    if (ticket !== configurationSequence) return;
    const pathMatches = site
      ? /^vhosts\/[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}\/[A-Za-z0-9_][A-Za-z0-9_.-]{0,74}\.conf$/.test(result.path)
      : result.path === "httpd_config.conf";
    if (result.project_id !== project || result.site !== site || !pathMatches ||
        typeof result.content !== "string" || result.content.length === 0 ||
        new TextEncoder().encode(result.content).length > 128 * 1024 ||
        !/^[a-f0-9]{64}$/.test(result.sha256)) {
      throw new Error("原始配置回执无法核对");
    }
    configuration.value = result;
  } catch (cause) {
    if (ticket === configurationSequence) configurationError.value = cause instanceof Error ? cause.message : "无法读取原始配置";
  } finally {
    if (ticket === configurationSequence) readingConfiguration.value = false;
  }
}

function downloadConfiguration() {
  const result = configuration.value;
  if (!props.canReadConfiguration || !result || result.project_id !== props.projectId) return;
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([result.content], { type: "text/plain;charset=utf-8" }));
  link.download = result.path.split("/").at(-1) ?? "openlitespeed.conf";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function closeSiteLog() {
  logSequence++;
  logSite.value = "";
  log.value = undefined;
  logError.value = "";
  readingLog.value = false;
}

async function readSiteLog(site: string, kind: LogKind = "access") {
  if (!props.canReadConfiguration || !report.value?.sites.some(row => row.name === site)) return;
  const ticket = ++logSequence;
  const project = props.projectId;
  logSite.value = site;
  logKind.value = kind;
  log.value = undefined;
  logError.value = "";
  readingLog.value = true;
  try {
    const result = await props.api<SiteLog>(`/docker/projects/${project}/openlitespeed-logs/${kind}?site=${encodeURIComponent(site)}`);
    if (ticket !== logSequence) return;
    if (result.project_id !== project || result.site !== site || result.kind !== kind ||
        !["ready", "inherited", "pending"].includes(result.state) ||
        typeof result.truncated !== "boolean" || typeof result.content !== "string" ||
        new TextEncoder().encode(result.content).length > 32 * 1024 ||
        (result.state !== "ready" && (result.content !== "" || result.truncated))) {
      throw new Error("站点日志与所选网站不一致");
    }
    log.value = result;
  } catch (cause) {
    if (ticket === logSequence) logError.value = cause instanceof Error ? cause.message : "无法读取站点日志";
  } finally {
    if (ticket === logSequence) readingLog.value = false;
  }
}

watch(() => [props.projectId, props.canReadConfiguration], () => {
  clearConfiguration();
  closeSiteLog();
}, { flush: "sync" });

function setting(value: boolean | null) {
  return value === null ? "未显式配置" : value ? "已启用" : "已停用";
}

onBeforeUnmount(() => { sequence++; clearConfiguration(); closeSiteLog(); });
</script>

<template>
  <section class="ols-sites" aria-label="OpenLiteSpeed 网站配置">
    <header>
      <h4>网站配置</h4>
      <div class="ols-site-actions">
        <el-button v-if="canReadConfiguration" :disabled="readingConfiguration || parameterPending" @click="readConfiguration()">查看主配置</el-button>
        <el-button :loading="busy" @click="readSites()">读取网站配置</el-button>
      </div>
    </header>
    <p v-if="notice" role="status">{{ notice }}</p>
    <el-alert v-if="error" role="alert" type="error" :closable="false" :title="error" />
    <p v-if="parameterNotice" role="status">{{ parameterNotice }}</p>
    <el-alert v-if="parameterError" type="error" :closable="false" :title="parameterError" />
    <el-popconfirm v-if="canReadConfiguration && (parameterError || report?.pending_site === '@server')" title="恢复上次未完成的主配置事务并重载？" @confirm="changeParameter('recover')">
      <template #reference><el-button :disabled="parameterPending">恢复未完成的主配置事务</el-button></template>
    </el-popconfirm>
    <p v-if="readingConfiguration" role="status">正在读取容器配置…</p>
    <el-alert v-if="configurationError" role="alert" type="error" :closable="false" :title="configurationError" />
    <section v-if="configuration" class="ols-raw-config" aria-label="原始配置">
      <header>
        <h4>{{ configuration.path }}</h4>
        <div class="ols-site-actions">
          <el-button v-if="!configuration.site" :disabled="parameterPending" @click="readConfiguration()">刷新参数</el-button>
          <el-button @click="downloadConfiguration">下载配置</el-button>
          <el-button :disabled="parameterPending" @click="clearConfiguration">关闭配置</el-button>
        </div>
      </header>
      <el-table v-if="mainParameters.length" :data="mainParameters" aria-label="OpenLiteSpeed 主配置参数">
        <el-table-column prop="label" label="参数" min-width="175" />
        <el-table-column prop="name" label="指令" min-width="190" />
        <el-table-column prop="value" label="文件配置值" min-width="128" />
        <el-table-column label="操作" width="90">
          <template #default="{ row }">
            <el-button link type="primary" :disabled="busy || parameterPending || !/^[0-9]+M?$/.test(row.value)"
              :aria-label="'修改 '+row.name" @click="selectParameter(row)">修改</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div v-if="editing" class="ols-site-actions">
        <span>{{ editing.label }}{{ editing.name === 'rollingSize' ? '（MiB）' : '' }}</span>
        <el-input-number v-model="parameterValue" :min="parameterLimits[editing.name][0]" :max="parameterLimits[editing.name][1]"
          :precision="0" :disabled="parameterPending" aria-label="新参数值" />
        <el-button :disabled="parameterPending || !Number.isInteger(parameterValue) || parameterValue === parseInt(editing.value,10)"
          @click="changeParameter('preview')">预览修改</el-button>
        <el-button :disabled="parameterPending" @click="selectParameter()">取消</el-button>
      </div>
      <div v-if="parameterPreview" class="ols-site-actions">
        <span>{{ parameterPreview.parameter?.name }}　{{ parameterPreview.previous_value }} → {{ parameterPreview.parameter?.value }}。重载影响此容器的全部网站。</span>
        <el-button type="primary" :loading="parameterPending" @click="changeParameter('apply')">确认保存并重载</el-button>
      </div>
      <pre tabindex="0" aria-label="原始配置内容">{{ configuration.content }}</pre>
      <p class="ols-config-digest">SHA-256 {{ configuration.sha256 }}</p>
    </section>
    <template v-if="report">
      <p>容器中保存的配置 · {{ formatPanelDateTime(report.observed_at) }}</p>
      <el-alert v-if="report.partial" type="warning" :closable="false"
        title="当前列表显示主配置中已核对的独立虚拟主机。" />
      <el-table :data="report.sites" row-key="name" empty-text="主配置没有独立虚拟主机">
        <el-table-column prop="name" label="虚拟主机" min-width="130" />
        <el-table-column label="监听器与域名" min-width="220">
          <template #default="{ row }">
            <span v-if="!row.bindings.length">无直接映射</span>
            <div v-for="entry in row.bindings" :key="entry.listener" class="ols-site-domains">
              {{ entry.listener }} · {{ entry.domains.join("、") }}
            </div>
          </template>
        </el-table-column>
        <el-table-column label="操作" :width="canReadConfiguration ? 238 : 118" align="right">
          <template #default="{ row }">
            <el-button v-if="canReadConfiguration" link type="primary" :aria-label="row.name + ' 原始配置'"
              :disabled="readingConfiguration || parameterPending" @click="readConfiguration(row.name)">原始配置</el-button>
            <el-button v-if="canReadConfiguration" link type="primary" :aria-label="row.name + ' 站点日志'"
              @click="readSiteLog(row.name)">日志</el-button>
            <el-button link type="primary" :aria-label="row.name + ' 重写设置'" :disabled="busy" @click="readSites(row.name)">重写设置</el-button>
          </template>
        </el-table-column>
      </el-table>
      <section v-if="logSite" class="ols-raw-config" aria-label="OpenLiteSpeed 站点日志">
        <header>
          <h4>{{ logSite }} · 站点日志</h4>
          <div class="ols-site-actions">
            <el-button :type="logKind === 'access' ? 'primary' : 'default'" :aria-pressed="logKind === 'access'"
              @click="readSiteLog(logSite, 'access')">访问日志</el-button>
            <el-button :type="logKind === 'error' ? 'primary' : 'default'" :aria-pressed="logKind === 'error'"
              @click="readSiteLog(logSite, 'error')">错误日志</el-button>
            <el-button :disabled="busy" @click="readSites(logSite)">轮转设置</el-button>
            <el-button @click="closeSiteLog">关闭日志</el-button>
          </div>
        </header>
        <p v-if="readingLog" role="status">正在读取站点日志…</p>
        <el-alert v-if="logError" role="alert" type="error" :closable="false" :title="logError" />
        <template v-if="log">
          <p v-if="log.state === 'inherited'">该日志使用服务器级配置。可在「服务」中查看容器日志。</p>
          <p v-else-if="log.state === 'pending'">独立日志文件尚未生成。</p>
          <template v-else>
            <p v-if="log.truncated">显示文件末尾最多 32 KiB。</p>
            <pre v-if="log.content" tabindex="0" aria-label="站点日志内容">{{ log.content }}</pre>
            <p v-else>站点日志为空。</p>
          </template>
        </template>
      </section>
      <section v-if="report.rewrite" aria-label="网站重写设置">
        <h4>{{ report.selected }} · 重写设置</h4>
        <el-alert v-if="report.rewrite.partial" type="warning" :closable="false" title="该虚拟主机的完整重写设置无法核对。" />
        <el-descriptions v-else border :column="2">
          <el-descriptions-item label="URL 重写">{{ setting(report.rewrite.enabled) }}</el-descriptions-item>
          <el-descriptions-item label="站点自动加载 .htaccess">{{ setting(report.rewrite.auto_load_htaccess) }}</el-descriptions-item>
        </el-descriptions>
        <el-alert v-if="report.rewrite.context_rewrite_files" class="ols-rewrite-edit" type="info" :closable="false"
          :title="`该站点有 ${report.rewrite.context_rewrite_files} 项局部 RewriteFile 配置，由对应 URL 范围单独加载。`" />
        <div v-if="report.pending_site === '@server'" class="ols-rewrite-edit"><el-alert type="warning" title="主配置有未完成的变更，请先恢复" :closable="false" /></div>
        <div v-else-if="report.pending_site" class="ols-rewrite-edit">
          <el-alert type="warning" :closable="false" :title="`网站 ${report.pending_site} 有未完成的配置变更`" />
          <el-button v-if="report.pending_site === report.selected" :loading="busy" @click="changeRewrite('recover')">恢复原配置并重载</el-button>
        </div>
        <div v-else-if="report.rewrite_editable" class="ols-rewrite-edit">
          <el-form label-position="top" class="ols-rewrite-fields">
            <el-form-item label="URL 重写变更">
              <el-select v-model="rewrite" aria-label="URL 重写变更" :disabled="busy">
                <el-option label="保留当前设置" value="keep" />
                <el-option label="启用" value="enable" />
                <el-option label="停用" value="disable" />
              </el-select>
            </el-form-item>
            <el-form-item label="站点自动加载 .htaccess 变更">
              <el-select v-model="htaccess" aria-label="站点自动加载 .htaccess 变更" :disabled="busy">
                <el-option label="保留当前设置" value="keep" />
                <el-option label="启用" value="enable" />
                <el-option label="停用" value="disable" />
              </el-select>
            </el-form-item>
          </el-form>
          <el-button :loading="busy" :disabled="!canPreview" @click="changeRewrite('preview')">预览重写配置</el-button>
          <template v-if="preview && !preview.after_php && !preview.after_log_rolling">
            <el-descriptions class="ols-rewrite-preview" border :column="2" title="重写变更预览">
              <el-descriptions-item label="URL 重写">{{ setting(preview.before.enabled) }} → {{ setting(preview.after.enabled) }}</el-descriptions-item>
              <el-descriptions-item label="站点自动加载 .htaccess">{{ setting(preview.before.auto_load_htaccess) }} → {{ setting(preview.after.auto_load_htaccess) }}</el-descriptions-item>
            </el-descriptions>
            <el-button type="primary" :loading="busy" @click="changeRewrite('apply')">保存并重载</el-button>
          </template>
        </div>
        <p v-else-if="!report.rewrite.partial">该站点的配置归属无法独立核对，当前可查看设置。</p>
      </section>
      <section v-if="canReadConfiguration && report.selected" aria-label="站点日志轮转" class="ols-rewrite-edit">
        <h4>{{ report.selected }} · 日志轮转</h4>
        <p v-if="!report.log_rolling?.length">该站点暂无可独立修改的日志轮转设置。</p>
        <template v-else>
          <el-form label-position="top" class="ols-rewrite-fields">
            <el-form-item label="日志类型">
              <el-select :model-value="logRollingKind" aria-label="轮转日志类型" :disabled="busy || !!report.pending_site"
                @update:model-value="chooseLogRolling">
                <el-option v-for="row in report.log_rolling" :key="row.kind" :value="row.kind"
                  :label="row.kind === 'access' ? '访问日志' : '错误日志'" />
              </el-select>
            </el-form-item>
            <el-form-item :label="'轮转大小（当前 ' + (currentLogRolling?.size ?? '未知') + '）'">
              <el-input v-model.trim="logRollingSize" aria-label="日志轮转大小" placeholder="例如 10M"
                maxlength="12" :disabled="busy || !!report.pending_site" />
            </el-form-item>
            <el-form-item v-if="currentLogRolling?.keep_days !== undefined" label="归档保留天数">
              <el-input-number v-model="logKeepDays" :min="0" :max="3650" :precision="0" aria-label="日志归档保留天数"
                :disabled="busy || !!report.pending_site" />
            </el-form-item>
            <el-form-item v-if="currentLogRolling?.compress_archive !== undefined" label="压缩轮转归档">
              <el-switch v-model="logCompressArchive" aria-label="压缩日志归档" :disabled="busy || !!report.pending_site" />
            </el-form-item>
          </el-form>
          <p>轮转大小支持 1 MiB 至 1 GiB，填 0 停用轮转。保留天数填 0 时，OpenLiteSpeed 不自动清理已轮转的日志。</p>
          <el-button :loading="busy" :disabled="!logRollingChange || !!report.pending_site" @click="changeRewrite('preview', 'log')">预览日志轮转配置</el-button>
          <template v-if="preview?.before_log_rolling && preview.after_log_rolling">
            <el-descriptions border :column="1" title="日志轮转配置预览">
              <el-descriptions-item label="轮转大小">{{ preview.before_log_rolling.size }} → {{ preview.after_log_rolling.size }}</el-descriptions-item>
              <el-descriptions-item v-if="preview.after_log_rolling.keep_days !== undefined" label="归档保留天数">
                {{ preview.before_log_rolling.keep_days }} → {{ preview.after_log_rolling.keep_days }}
              </el-descriptions-item>
              <el-descriptions-item v-if="preview.after_log_rolling.compress_archive !== undefined" label="压缩轮转归档">
                {{ preview.before_log_rolling.compress_archive ? '开启' : '关闭' }} → {{ preview.after_log_rolling.compress_archive ? '开启' : '关闭' }}
              </el-descriptions-item>
            </el-descriptions>
            <el-button type="primary" :loading="busy" @click="changeRewrite('apply', 'log')">保存轮转设置并重载</el-button>
          </template>
        </template>
      </section>
      <section v-if="report.php_overrides" aria-label="网站 PHP 设置" class="ols-rewrite-edit">
        <p>同一 OpenLiteSpeed 容器内的 PHP 工作进程会按请求重新加载，各站点仍使用自己的参数。</p>
        <h4>{{ report.selected }} · PHP 设置</h4>
        <el-descriptions border :column="2">
          <el-descriptions-item label="内存上限">{{ report.php_overrides.memory_mib === null ? '继承' : report.php_overrides.memory_mib + ' MiB' }}</el-descriptions-item>
          <el-descriptions-item label="执行时限">{{ report.php_overrides.max_execution_seconds === null ? '继承' : report.php_overrides.max_execution_seconds + ' 秒' }}</el-descriptions-item>
          <el-descriptions-item v-if="!report.upload_limits_unverified" label="单文件上传上限">{{ report.php_overrides.upload_max_filesize ?? '继承' }}</el-descriptions-item>
          <el-descriptions-item v-if="!report.upload_limits_unverified" label="POST 请求体上限">{{ report.php_overrides.post_max_size ?? '继承' }}</el-descriptions-item>
          <el-descriptions-item v-if="!report.input_limits_unverified" label="每类输入变量数">{{ report.php_overrides.max_input_vars ?? '继承' }}</el-descriptions-item>
          <el-descriptions-item v-if="!report.input_limits_unverified" label="单次上传文件数">{{ report.php_overrides.max_file_uploads ?? '继承' }}</el-descriptions-item>
        </el-descriptions>
        <div v-if="report.php_editable && !report.pending_site" class="ols-rewrite-edit">
          <el-form label-position="top" class="ols-rewrite-fields">
            <el-form-item label="PHP 内存上限（MiB，0 为继承）">
              <el-input-number v-model="phpMemory" :min="0" :max="4096" :precision="0" aria-label="PHP 内存上限" :disabled="busy" />
            </el-form-item>
            <el-form-item label="PHP 执行时限（秒，0 为继承）">
              <el-input-number v-model="phpExecution" :min="0" :max="600" :precision="0" aria-label="PHP 执行时限" :disabled="busy" />
            </el-form-item>
            <el-form-item v-if="!report.upload_limits_unverified" label="单文件上传上限">
              <el-input v-model.trim="phpUploadSize" placeholder="例如 16M，留空继承" maxlength="12" aria-label="单文件上传上限" :disabled="busy" />
            </el-form-item>
            <el-form-item v-if="!report.upload_limits_unverified" label="POST 请求体上限">
              <el-input v-model.trim="phpPostSize" placeholder="例如 20M，留空继承" maxlength="12" aria-label="POST 请求体上限" :disabled="busy" />
            </el-form-item>
            <el-form-item v-if="!report.input_limits_unverified" label="每类输入变量数（-1 为继承）">
              <el-input-number v-model="phpInputVars" :min="-1" :max="100000" :precision="0" aria-label="每类输入变量数" :disabled="busy" />
            </el-form-item>
            <el-form-item v-if="!report.input_limits_unverified" label="单次上传文件数（-1 为继承）">
              <el-input-number v-model="phpUploadCount" :min="-1" :max="1024" :precision="0" aria-label="单次上传文件数" :disabled="busy" />
            </el-form-item>
          </el-form>
          <p v-if="report.input_limits_unverified">原配置中的变量数或文件数无法核对，请先查看原配置。</p>
          <p v-else>输入变量数分别限制 GET、POST 和 Cookie。上传文件数为 0 时禁止上传文件。</p>
          <p v-if="report.upload_limits_unverified">现有上传设置需要从原配置核对，其他 PHP 设置仍可编辑。</p>
          <p v-else>上传和请求体设置支持字节及 K、M、G 单位，每项最多 1G。请求体还包含表单数据和上传头部。</p>
          <el-button :loading="busy" :disabled="!phpChange" @click="changeRewrite('preview', 'php')">预览 PHP 设置</el-button>
          <template v-if="preview?.before_php && preview.after_php">
            <el-descriptions class="ols-rewrite-preview" border :column="2" title="PHP 变更预览">
              <el-descriptions-item label="内存上限（MiB）">{{ preview.before_php.memory_mib ?? '继承' }} → {{ preview.after_php.memory_mib ?? '继承' }}</el-descriptions-item>
              <el-descriptions-item label="执行时限（秒）">{{ preview.before_php.max_execution_seconds ?? '继承' }} → {{ preview.after_php.max_execution_seconds ?? '继承' }}</el-descriptions-item>
              <el-descriptions-item v-if="!report.upload_limits_unverified" label="单文件上传上限">{{ preview.before_php.upload_max_filesize ?? '继承' }} → {{ preview.after_php.upload_max_filesize ?? '继承' }}</el-descriptions-item>
              <el-descriptions-item v-if="!report.upload_limits_unverified" label="POST 请求体上限">{{ preview.before_php.post_max_size ?? '继承' }} → {{ preview.after_php.post_max_size ?? '继承' }}</el-descriptions-item>
              <el-descriptions-item v-if="!report.input_limits_unverified" label="每类输入变量数">{{ preview.before_php.max_input_vars ?? '继承' }} → {{ preview.after_php.max_input_vars ?? '继承' }}</el-descriptions-item>
              <el-descriptions-item v-if="!report.input_limits_unverified" label="单次上传文件数">{{ preview.before_php.max_file_uploads ?? '继承' }} → {{ preview.after_php.max_file_uploads ?? '继承' }}</el-descriptions-item>
            </el-descriptions>
            <el-button type="primary" :loading="busy" @click="changeRewrite('apply', 'php')">保存 PHP 设置并重载</el-button>
          </template>
        </div>
      </section>
    </template>
  </section>
</template>

<style scoped>
.ols-sites { margin-top: 16px; }
.ols-sites > header, .ols-raw-config > header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }
.ols-site-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.ols-site-actions :deep(.el-button + .el-button) { margin-left: 0; }
.ols-raw-config { margin: 12px 0; }
.ols-raw-config pre { margin: 8px 0; padding: 12px; max-height: 320px; overflow: auto; background: var(--el-fill-color-light); border: 1px solid var(--el-border-color-light); border-radius: 6px; }
.ols-raw-config h4, .ols-config-digest { overflow-wrap: anywhere; }
.ols-config-digest { font-size: 0.85rem; }
.ols-site-domains { overflow-wrap: anywhere; }
.ols-rewrite-edit { margin-top: 12px; }
.ols-rewrite-fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap: 12px; }
.ols-rewrite-preview { margin: 12px 0; }
</style>
