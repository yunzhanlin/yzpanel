<script setup lang="ts">

import {mysqlHealth} from './runtimeParameters'
import {mysqlTrend,parseSlowQueries} from './serviceMetrics'
import { counterRate, kibRate, sqlCount, sqlColumns, transactionRate, type Sample } from "./serviceSamples";
import MetricStrip from './MetricStrip.vue'
import ServiceWindow from './ServiceWindow.vue'

import { computed, onBeforeUnmount, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";
import MySQLTuningManager from "./MySQLTuningManager.vue";
import MySQLConfiguration from "./MySQLConfiguration.vue";
import MySQLStorage from "./MySQLStorage.vue";
import MySQLBinaryLogs from "./MySQLBinaryLogs.vue";
import MySQLMemoryProtection from "./MySQLMemoryProtection.vue";
import { databaseServiceView, type DatabaseServiceObservation, type DatabaseServiceRecord } from "./databaseServiceState";
import { formatPanelDateTime } from "./panelTime";

interface Server extends DatabaseServiceRecord { name: string }
interface Instance extends DatabaseServiceObservation { socket: string; data_dir: string; system_user: string }
interface Inventory { servers: Server[]; actual: { servers: Instance[] } }
interface Connections { sampled_at: string; connections: { server_id: string; clients: number }[] }
interface Diagnostics {
  server_id: string; release_id: string; sampled_at: string; sample_state: string;
  settings: Record<string, string>; counters: Record<string, string>;
  transport?: { required?: boolean; protocols?: string[]; not_before?: string; not_after?: string };
  log_state: string; error_log?: string; log_truncated?: boolean;
  slow_log_state?: string; slow_log?: string; slow_log_truncated?: boolean;
}
const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  onJob: (id: string) => Promise<void>;
  canManageTransport?: boolean;
}>();
const emit = defineEmits<{ databases: [] }>();
const visible = ref(false), busy = ref(false), actionBusy = ref(false);
const selected = ref(""), preferredRelease = ref(""), tab = ref("service"), error = ref(""), connectionsError = ref("");
const inventory = ref<Inventory>(), connections = ref<Connections>();
const diagnostics = ref<Diagnostics>(), diagnosticsBusy = ref(false), diagnosticsError = ref("");
const transportRevision = ref(0);
const diagnosticsRevision = ref(0), logSearch = ref("");
const logTabs = [
  {kind: "error", name: "error-log", label: "错误日志"},
  {kind: "slow", name: "slow-log", label: "慢查询日志"},
] as const;
const activeLog = computed(() => logTabs.find(entry => entry.name === tab.value)?.kind);

const mysqlPages=computed(()=>current.value?[
 ['service','服务','实例管理'],['connections','连接状态'],['diagnostics','当前状态'],
 ['endpoint','端口配置','参数配置'],['storage','存储位置'],
 ...(props.canManageTransport?[['configuration','配置文件'] as const,['memory-protection','内存保护'] as const]:[]),
 ['tuning','性能设置'],['transport','TLS 连接'],['error-log','错误日志','日志排查'],['slow-log','慢查询日志'],['binary-logs','二进制日志']
] as const:[['service','服务']] as const)
const autoSample=ref(false), samples=ref<Sample[]>([]),lastSample=ref<Diagnostics>()
const trend=ref<ReturnType<typeof mysqlTrend>>()
const minDuration = ref<number>(), minScanned = ref<number>();
const slowFilter = computed(() => !!minDuration.value || !!minScanned.value);
const slowRows = computed(() => matchingSlow.value.filter(item =>
  item.duration >= (minDuration.value ?? 0) && item.examined >= (minScanned.value ?? 0)));
let timer:ReturnType<typeof setTimeout>|undefined
function schedule(){
 clearTimeout(timer)
 if(visible.value && tab.value==='diagnostics' && autoSample.value && !diagnosticsBusy.value && !busy.value && current.value)
   timer=setTimeout(()=>{if(document.hidden) schedule(); else diagnosticsRevision.value++},5000)
}
watch([visible,tab,selected],()=>{autoSample.value=false;lastSample.value=undefined;samples.value=[];trend.value=undefined;clearTimeout(timer)},{flush:'sync'})
watch([autoSample,diagnosticsBusy,busy],schedule)
onBeforeUnmount(()=>clearTimeout(timer))
let epoch = 0, diagnosticsEpoch = 0;
const current = computed(() => inventory.value?.servers.find(item => item.id === selected.value));
const observation = computed(() => inventory.value?.actual.servers.find(item => item.id === selected.value));
const service = computed(() => current.value ? databaseServiceView(current.value, observation.value, !!inventory.value) : undefined);
const connection = computed(() => connections.value?.connections.find(item => item.server_id === selected.value));
const stateNames = {running:"运行正常",stopped:"已停止",creating:"创建中",attention:"需核对"};
const connectionsUsed=computed(()=>{
 const d=diagnostics.value
 if(!d||d.sample_state!=='ready'||d.server_id!==current.value?.id)return null
 const limit=Number(d.settings.max_connections),used=Number(d.counters.threads_connected)
 if(!Number.isSafeInteger(limit)||limit<=0||!Number.isSafeInteger(used)||used<0||!d.counters.threads_connected)return null
 return {used,limit,peak:sqlCount(d.counters.max_used_connections),percent:Math.round(1000*used/limit)/10}
})
const diagnosticSettings = {
  key_buffer_size:"MyISAM 索引缓存（字节）",innodb_log_buffer_size:"InnoDB 日志缓存（字节）",thread_stack:"线程栈（字节）",
  max_connections: "最大连接数", innodb_buffer_pool_size: "InnoDB 缓冲池（字节）",
  innodb_redo_log_capacity: "Redo 日志容量（字节）", table_open_cache: "表缓存",
  slow_query_log: "慢日志", log_output: "日志输出", long_query_time: "慢查询阈值（秒）",
  log_bin: "二进制日志", performance_schema: "Performance Schema",
};
const slowLogMessages: Record<string, string> = {
  disabled: "该实例未启用慢查询日志。",
  no_file_output: "当前实例没有文件形式的慢查询日志。",
  outside_instance: "当前慢日志文件未绑定到此实例的日志或数据目录。",
  missing: "该实例尚未生成慢查询日志文件。",
  restricted: "慢查询日志仅完整主机管理员可见。",
  unavailable: "无法核对该实例的慢查询日志。",
};
const diagnosticCounters = {
  com_commit:"显式提交次数", com_rollback:"显式回滚次数",
  connections:"总连接次数",bytes_sent:"发送字节数",bytes_received:"接收字节数",opened_tables:"累计打开表",open_tables:"当前打开表",select_full_join:"全表关联次数",select_scan:"全表扫描次数",sort_merge_passes:"排序合并次数",table_locks_waited:"等待表锁次数",
  uptime: "运行时长（秒）", threads_connected: "当前连接线程", threads_running: "正在运行线程",
  max_used_connections: "连接峰值", queries: "累计查询", slow_queries: "累计慢查询", aborted_connects: "累计连接失败",
};
const sampleMessages: Record<string, string> = {
  unavailable: "暂无实时数据。请核对实例服务状态后重试。",
  deferred: "实例正在维护，实时采样暂缓。",
  identity_mismatch: "实际端口、目录或版本与该实例记录不一致。",
};

const certificateStatus = computed(() => {
  const sample = diagnostics.value;
  const transport = sample?.transport;
  if (!sample || !transport?.not_before || !transport.not_after) return;
  const from = Date.parse(transport.not_before), until = Date.parse(transport.not_after);
  const observed = Date.parse(sample.sampled_at);
  if (!Number.isFinite(observed) || !(from < until)) return;
  if (observed < from) return "待生效";
  if (observed >= until) return "已过期";
  return "有效期内";
});

const logSources = computed(() => {
  const snapshot = diagnostics.value;
  return {
    error: snapshot?.log_state === "ready" ? snapshot.error_log || "" : "",
    slow: snapshot?.slow_log_state === "ready" ? snapshot.slow_log || "" : "",
  };
});
const matchingSlow = computed(() => parseSlowQueries(logSources.value.slow)
  .filter(row => row.block.toLowerCase().includes(logSearch.value.trim().toLowerCase())));
const filteredLogs = computed(() => {
  const term = logSearch.value.trim().toLowerCase();
  const sources = logSources.value;
  if (!term && !slowFilter.value) return sources;
  const matches = (entry: string) => entry.toLowerCase().includes(term);
  return {
    error: sources.error.split("\n").filter(matches).join("\n"),
    slow: slowFilter.value ? slowRows.value.map(row => row.block).join("") : sources.slow.split(/(?=^# Time: )/m).filter(matches).join(""),
  };
});

function downloadLog(kind: keyof typeof logSources.value) {
  const snapshot = diagnostics.value;
  const server = current.value;
  const content = filteredLogs.value[kind];
  if (!visible.value || activeLog.value !== kind || busy.value || diagnosticsBusy.value ||
      !server || snapshot?.server_id !== server.id || snapshot.release_id !== server.release_id || !content) return;

  const href = URL.createObjectURL(new Blob([content], {type: "text/plain;charset=utf-8"}));
  const link = document.createElement("a");
  link.href = href;
  link.download = kind === "error" ? "mysql-error.log" : "mysql-slow.log";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(href), 1000);
}

watch([visible, selected, tab], () => { logSearch.value = ""; minDuration.value = minScanned.value = undefined; }, {flush: "sync"});

watch([visible, tab, selected, busy, transportRevision, diagnosticsRevision], async () => {
  const request = ++diagnosticsEpoch;
  if (tab.value !== "diagnostics" || !autoSample.value || selected.value !== diagnostics.value?.server_id)
    diagnostics.value = undefined;
  diagnosticsError.value = "";
  diagnosticsBusy.value = false;
  const server = current.value;
  const scope = tab.value === "transport" || tab.value === "diagnostics" ? "metrics" : activeLog.value;
  if (!visible.value || !scope || busy.value || !server) return;
  diagnosticsBusy.value = true;
  try {
    const result = await props.api<Diagnostics>(`/databases/instances/${server.id}/diagnostics?scope=${scope}`);
    if (request !== diagnosticsEpoch) return;
    if (server.id !== result.server_id || server.release_id !== result.release_id) {
      throw Error("返回的诊断数据与当前实例不符。");
    }
    if (result.sample_state === "ready" && (!result.counters || !result.settings || !Number.isFinite(Date.parse(result.sampled_at)))) {
      throw Error("实例采样数据不完整");
    }
    diagnostics.value = result
    if(tab.value==='diagnostics'){
      const prev = lastSample.value;
      const at = Date.parse(result.sampled_at);
      const ready = result.sample_state === "ready";
      const diff = ready ? mysqlTrend(prev, result) : undefined;
      const rate = (key: string) => prev && diff ? kibRate(prev.counters[key], result.counters[key], diff.elapsed) : null;
      samples.value = ready ? [...(diff ? samples.value.slice(-59) : []), { at, values: [
        diff?.qps ?? null, sqlCount(result.counters.threads_connected), sqlCount(result.counters.threads_running),
        rate("bytes_received"), rate("bytes_sent"),
        prev && diff ? transactionRate(prev.counters, result.counters, diff.elapsed) : null,
        prev && diff ? counterRate(prev.counters.connections, result.counters.connections, diff.elapsed) : null,
        diff?.aborted === undefined ? null : diff.aborted / diff.elapsed,
      ] }] : [];
      trend.value = diff;
      lastSample.value = ready ? result : undefined;
    };
  } catch (cause) {
    if (request === diagnosticsEpoch) {
      diagnosticsError.value = (cause as Error).message;
      diagnostics.value = lastSample.value = trend.value = undefined;
      samples.value = [];
      autoSample.value = false;
    }
  } finally {
    if (request === diagnosticsEpoch) diagnosticsBusy.value = false;
  }
});

async function refresh() {
  const request = ++epoch;
  busy.value = true;
  error.value = connectionsError.value = "";
  inventory.value = connections.value = undefined;
  try {
    const result = await props.api<Inventory>("/databases");
    if (request !== epoch) return;
    inventory.value = result;
    if (!result.servers.some(item => item.id === selected.value)) {
      const matching = preferredRelease.value
        ? result.servers.find(item => item.release_id === preferredRelease.value)
        : result.servers[0];
      selected.value = matching?.id || "";
    }
    try {
      const sample = await props.api<Connections>("/databases/connections");
      if (request === epoch) connections.value = sample;
    } catch (cause) {
      if (request === epoch) connectionsError.value = (cause as Error).message;
    }
  } catch (cause) {
    if (request === epoch) error.value = (cause as Error).message;
  } finally {
    if (request === epoch) busy.value = false;
  }
}

function inspect(release = "") {
  preferredRelease.value = release;
  selected.value = "";
  tab.value = "service";
  visible.value = true;
  void refresh();
}
function close() {
  ++epoch;
  ++diagnosticsEpoch;
  inventory.value = connections.value = undefined;
  busy.value = actionBusy.value = false;
}
function actionAllowed(action: "start" | "stop" | "restart") {
  return action === "restart" ? service.value?.state === "running" : service.value?.actions.some(item => item.action === action);
}
async function operate(action: "start" | "stop" | "restart", label: string) {
  const server = current.value, request = epoch;
  if (!server || busy.value || actionBusy.value || !actionAllowed(action)) return;
  actionBusy.value = true;
  const impact = action === "stop" ? "该实例将停止并关闭自启，应用连接会中断。" : action === "restart" ? "该实例的数据库连接会短暂中断。" : "核对实例后启用服务与自启。";
  try {
    await ElMessageBox.confirm(`确认${label}「${server.name}」？${impact}`, "MySQL 实例操作", {
      type: "warning",
      confirmButtonText: label,
      cancelButtonText: "取消",
    });
    if (!visible.value || request !== epoch || selected.value !== server.id || !actionAllowed(action)) return;
    const {job_id} = await props.api<{job_id:string}>(`/databases/instances/${server.id}/${action}`, "POST", {});
    if (request !== epoch) return;
    visible.value = false;
    await props.onJob(job_id);
  } catch (cause) {
    if (request === epoch && cause instanceof Error) error.value = cause.message;
  } finally {
    if (request === epoch) actionBusy.value = false;
  }
}
const canChangePort = computed(() => props.canManageTransport && service.value?.state === "stopped" && tab.value === "endpoint");
async function changePort() {
  const server = current.value, request = epoch;
  if (!server || !canChangePort.value || actionBusy.value || busy.value) return;
  actionBusy.value = true;
  error.value = "";
  try {
    const {value} = await ElMessageBox.prompt(
      `「${server.name}」目前使用 ${server.port}。保存后由下次启动使用新端口，请同步修改使用 TCP 的应用连接。`,
      "修改 MySQL 端口",
      {
        type: "warning", inputValue: String(server.port), confirmButtonText: "保存端口", cancelButtonText: "取消",
        inputValidator: (candidate) => {
          const value = Number(candidate);
          return (/^\d{5}$/.test(candidate) && value >= 13306 && value <= 13999 && value !== server.port) ||
            "请输入与当前不同的端口，范围为 13306–13999。";
        },
      },
    );
    if (!visible.value || request !== epoch || selected.value !== server.id || !canChangePort.value) return;
    const {job_id} = await props.api<{job_id:string}>(`/databases/instances/${server.id}/port`, "POST", {
      expected_port: server.port, port: Number(value),
    });
    if (request !== epoch) return;
    if (!/^[a-f0-9]{32}$/.test(job_id)) throw new Error("请在任务中心核对端口修改请求。");
    visible.value = false;
    await props.onJob(job_id);
  } catch (cause) {
    if (request === epoch && cause instanceof Error) error.value = cause.message;
  } finally {
    if (request === epoch) actionBusy.value = false;
  }
}
async function openStorageJob(id: string) {
  visible.value = false;
  try {
    await props.onJob(id);
  } catch (cause) {
    if (cause instanceof Error) error.value = cause.message;
  }
}
onBeforeUnmount(close);
defineExpose({ inspect });
</script>

<template>
  <el-dialog v-model="visible" title="MySQL · 实例管理" width="min(860px, 95vw)" class="app-management-surface stack-console" :close-on-click-modal="false" @close="close">
    <ServiceWindow family="mysql" name="MySQL" :version="observation?.version||current?.release_id" :status="service?stateNames[service.state]:undefined" :healthy="service?.state==='running'" :items="mysqlPages" :tab="tab" @select="tab=$event" :locked="actionBusy">
     <template #tools>
      <el-select v-model="selected" aria-label="MySQL 实例" placeholder="选择 MySQL 实例" filterable :disabled="busy || actionBusy">
        <el-option v-for="row in inventory?.servers || []" :key="row.id" :value="row.id" :label="`${row.name} · ${row.release_id}`" />
      </el-select>
      <el-button :loading="busy" :disabled="actionBusy" @click="refresh()">刷新状态</el-button>
      <el-button @click="visible = false; emit('databases')">数据库管理</el-button>
    </template>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <div v-loading="busy" class="mysql-runtime-content">
      <el-tabs v-if="current" v-model="tab" class="mysql-runtime-tabs">
        <el-tab-pane name="service" label="服务">
          <div class="svc-kpis">
            <button @click="tab='endpoint'">实例端口<strong>{{current.port||'—'}}</strong></button>
            <button @click="tab='connections'">客户端连接<strong>{{connection?.clients??'—'}}</strong></button>
            <button @click="tab='storage'">数据目录<strong>查看路径 ›</strong></button>
            <button @click="tab='diagnostics'">实时采样<strong>查看 QPS ›</strong></button>
          </div>
          <div class="svc-actions">
          <el-tag v-if="service"  :type="service.state === 'running' ? 'success' : service.state === 'attention' ? 'warning' : 'info'">{{ stateNames[service.state] }}</el-tag>
          <el-button v-for="item in service?.actions || []" :key="item.action" :disabled="actionBusy || busy" @click="operate(item.action, item.label)">{{ item.label }}</el-button>
          <el-button v-if="service?.state === 'running'" :disabled="actionBusy || busy" @click="operate('restart', '重启')">重启</el-button>
          </div>
          <p v-if="service?.detail" role="status">{{ service.detail }}</p>
          <dl class="mysql-runtime-properties">
            <dt>实例</dt><dd>{{ current.name }}</dd>
            <dt>安装版本</dt><dd>{{ current.release_id }}</dd>
            <dt>实际版本</dt><dd>{{ observation?.version || '待核对' }}</dd>
            <dt>服务账户</dt><dd>{{ observation?.system_user || '待核对' }}</dd>
          </dl>
        </el-tab-pane>
        <el-tab-pane v-if="canManageTransport" name="configuration" label="配置文件" lazy>
          <div class="svc-tools"><el-button @click="tab='tuning'">修改运行参数</el-button><el-button @click="tab='endpoint'">配置端口</el-button></div>
          <MySQLConfiguration v-if="tab === 'configuration'" :server="current" :api="api" />
        </el-tab-pane>
        <el-tab-pane name="endpoint" label="端口配置">
          <dl class="mysql-runtime-properties">
            <dt>已保存端口</dt><dd>{{ current.port }}</dd>
            <dt>实际监听端口</dt><dd>{{ observation?.service_state === 'active' && observation.authenticated ? observation.port : service?.state === 'stopped' ? '实例未运行' : '待核对' }}</dd>
            <dt>Unix 套接字</dt><dd>{{ observation?.socket || '待核对' }}</dd>
          </dl>
          <el-button v-if="canManageTransport" type="primary" :loading="actionBusy" :disabled="!canChangePort || busy" @click="changePort">修改端口</el-button>
          <p v-if="canManageTransport && service?.state === 'running'">请先在「服务」中停止实例。</p>
        </el-tab-pane>
        <el-tab-pane name="storage" label="存储位置" lazy>
          <MySQLStorage v-if="tab === 'storage' && canManageTransport" :server="current" :api="api" :busy="busy || actionBusy" @move-job="openStorageJob" />
          <dl v-else-if="!canManageTransport" class="mysql-runtime-properties">
            <dt>数据目录</dt><dd>{{ observation?.data_dir || '待核对' }}</dd>
          </dl>
        </el-tab-pane>
        <el-tab-pane name="connections" label="连接状态">
          <el-alert v-if="connectionsError" :title="connectionsError" type="warning" :closable="false" />
          <dl v-else class="mysql-runtime-properties">
            <dt>客户端连接数</dt><dd>{{ connection?.clients ?? '无当前样本' }}</dd>
            <dt>采样时间</dt><dd>{{ connections ? formatPanelDateTime(connections.sampled_at) : '待核对' }}</dd>
          </dl>
        </el-tab-pane>
        <el-tab-pane name="tuning" label="性能设置" lazy>
          <MySQLTuningManager :api="api" :instance="current.id" :release="current.release_id" :active="visible && tab === 'tuning' && !busy" />
        </el-tab-pane>
        <el-tab-pane name="diagnostics" label="当前状态">
          <div v-loading="diagnosticsBusy && !diagnostics" class="mysql-diagnostics">
            <div class="mysql-runtime-toolbar">
              <el-checkbox v-model="autoSample">每 5 秒采样</el-checkbox>
              <el-button :disabled="busy || diagnosticsBusy" @click="diagnosticsRevision++">刷新状态数据</el-button>
            </div>
            <el-alert v-if="diagnosticsError" :title="diagnosticsError" type="error" :closable="false" />
            <MetricStrip title="MySQL" :columns="sqlColumns" :samples="samples"/>
            <div v-if="trend" class="svc-kpis"><div>采样间隔<strong>{{trend.elapsed.toFixed(1)}} 秒</strong></div><div>每秒慢查询<strong>{{trend.slow === undefined ? '—' : (trend.slow / trend.elapsed).toFixed(2)}}</strong></div><div>新增慢查询<strong>{{trend.slow??'—'}}</strong></div><div>新增失败连接<strong>{{trend.aborted??'—'}}</strong></div></div>
            <p v-if="samples.length" class="svc-tip">速率按相邻两次采样计算。提交与回滚仅统计 COMMIT、ROLLBACK 命令。</p>
            <template v-if="diagnostics">
              <p v-if="!samples.length">采样时间 {{ formatPanelDateTime(diagnostics.sampled_at) }}</p>
              <el-alert v-if="diagnostics.sample_state !== 'ready'"
                :title="sampleMessages[diagnostics.sample_state] || '实时状态待核对'" type="warning" :closable="false" />
              <section v-else-if="connectionsUsed" class="mysql-usage">
                <strong>连接占用 {{connectionsUsed.used}} / {{connectionsUsed.limit}} · 峰值 {{connectionsUsed.peak ?? '—'}}</strong>
                <el-progress :percentage="Math.min(100,connectionsUsed.percent)" :status="connectionsUsed.percent>=85?'warning':undefined"/>
                <span>{{connectionsUsed.percent>=85?'接近连接上限，建议核对连接来源及峰值':'剩余连接额度 '+Math.max(0,connectionsUsed.limit-connectionsUsed.used)}}</span>
                <el-button link type="primary" @click="tab='connections'">查看连接状态</el-button>
              </section>
              <div v-if="diagnostics.sample_state==='ready'" class="svc-kpis">
               <div v-for="item in mysqlHealth(diagnostics.counters)" :key="item.label">{{item.label}}<strong>{{item.value}}</strong></div>
              </div>
              <div v-if="diagnostics.sample_state==='ready'" class="mysql-diagnostic-columns">
                <section aria-label="生效参数">
                  <h3>生效参数</h3>
                  <dl class="mysql-runtime-properties">
                    <template v-for="(label, key) in diagnosticSettings" :key="key">
                      <dt>{{ label }}</dt><dd>{{ diagnostics.settings[key] ?? '暂无数据' }}</dd>
                    </template>
                  </dl>
                </section>
                <section aria-label="运行计数">
                  <h3>运行计数</h3>
                  <dl class="mysql-runtime-properties">
                    <template v-for="(label, key) in diagnosticCounters" :key="key">
                      <dt>{{ label }}</dt><dd>{{ diagnostics.counters[key] ?? '暂无数据' }}</dd>
                    </template>
                  </dl>
                </section>
              </div>
            </template>
          </div>
        </el-tab-pane>
        <el-tab-pane v-for="entry in logTabs" :key="entry.name" :name="entry.name" :label="entry.label" lazy>
          <div v-if="tab === entry.name" v-loading="diagnosticsBusy" class="mysql-diagnostics">
            <div class="mysql-runtime-toolbar">
              <el-input v-if="logSources[entry.kind]" v-model="logSearch" aria-label="筛选 MySQL 日志"
                :placeholder="`搜索当前实例的${entry.label}`" maxlength="160" clearable />
              <el-button :disabled="busy || diagnosticsBusy" @click="diagnosticsRevision++">刷新日志</el-button>
            </div>
            <el-alert v-if="diagnosticsError" :title="diagnosticsError" type="error" :closable="false" />
            <template v-if="diagnostics">
              <p>采样时间 {{ formatPanelDateTime(diagnostics.sampled_at) }}</p>
              <section v-if="entry.kind === 'error'" aria-label="错误日志">
                <div class="mysql-runtime-toolbar">
                  <h3>错误日志</h3>
                  <el-button v-if="logSources.error" size="small" :disabled="!filteredLogs.error" @click="downloadLog('error')">下载错误日志</el-button>
                </div>
                <template v-if="diagnostics.log_state === 'ready'">
                  <p v-if="diagnostics.log_truncated">显示最近 32 KiB 内的完整行。</p>
                  <pre v-if="filteredLogs.error" tabindex="0">{{ filteredLogs.error }}</pre>
                  <p v-else>{{ logSources.error ? "错误日志没有匹配项。" : "错误日志暂无记录。" }}</p>
                </template>
                <p v-else-if="diagnostics.log_state === 'missing'">该实例尚未生成错误日志。</p>
                <p v-else-if="diagnostics.log_state === 'restricted'">错误日志仅完整主机管理员可见。</p>
                <p v-else>无法核对该实例的错误日志。</p>
              </section>
              <section v-else aria-label="慢查询日志">
                <div class="mysql-runtime-toolbar">
                  <h3>慢查询日志</h3>
                  <el-button v-if="logSources.slow" size="small" :disabled="!filteredLogs.slow" @click="downloadLog('slow')">下载慢查询日志</el-button>
                </div>
                <template v-if="diagnostics.slow_log_state === 'ready'">
                  <p v-if="diagnostics.slow_log_truncated">显示文件末尾最多 32 KiB 的内容。</p>
                  <div class="svc-tools" v-if="logSources.slow">
                    <el-input-number v-model="minDuration" :min="0" :precision="3" :step="0.1" placeholder="耗时 ≥ 秒" aria-label="最短耗时秒"/>
                    <el-input-number v-model="minScanned" :min="0" :precision="0" placeholder="扫描行 ≥" aria-label="最少扫描行"/>
                    <span>完整记录 {{slowRows.length}} / {{matchingSlow.length}}</span>
                    <el-button v-if="slowFilter" link type="primary" @click="minDuration=minScanned=undefined">清除阈值</el-button>
                  </div>
                  <el-table v-if="slowRows.length" :data="slowRows" max-height="300" :default-sort="{prop:'duration',order:'descending'}">
                    <el-table-column type="expand"><template #default="{row}"><pre>{{row.block}}</pre></template></el-table-column>
                    <el-table-column prop="time" label="时间" min-width="172"/>
                    <el-table-column prop="duration" sortable label="耗时 (秒)" min-width="122"/>
                    <el-table-column prop="lock" sortable label="锁等待 (秒)" min-width="130"/>
                    <el-table-column prop="examined" sortable label="扫描行" min-width="106"/>
                    <el-table-column prop="sent" sortable label="返回行" min-width="106"/>
                  </el-table>
                  <details v-if="filteredLogs.slow" :open="!slowRows.length">
                    <summary>查看筛选后的原始日志</summary>
                    <pre tabindex="0">{{ filteredLogs.slow }}</pre>
                  </details>
                  <p v-else>{{ logSources.slow ? "慢查询日志没有匹配项。" : "慢查询日志暂无记录。" }}</p>
                </template>
                <p v-else>{{ slowLogMessages[diagnostics.slow_log_state || "unavailable"] || slowLogMessages.unavailable }}</p>
              </section>
            </template>
          </div>
        </el-tab-pane>
        <el-tab-pane name="binary-logs" label="二进制日志" lazy>
          <MySQLBinaryLogs :api="api" :instance="current.id" :release="current.release_id"
            :active="visible && tab === 'binary-logs' && !busy" @retention="tab = 'tuning'" />
        </el-tab-pane>
        <el-tab-pane v-if="canManageTransport" name="memory-protection" label="内存保护" lazy>
          <MySQLMemoryProtection :key="current.id" :api="api" :instance="current.id" :release="current.release_id"
            :active="visible && tab === 'memory-protection' && !busy && !actionBusy" :running="service?.state === 'running'"
            @restart="operate('restart', '重启')" />
        </el-tab-pane>
        <el-tab-pane name="transport" label="TLS 连接" lazy>
          <div v-loading="diagnosticsBusy" class="mysql-diagnostics">
            <div class="mysql-runtime-toolbar">
              <el-button :disabled="busy || diagnosticsBusy" @click="diagnosticsRevision++">刷新诊断</el-button>
            </div>
            <el-alert v-if="diagnosticsError" :title="diagnosticsError" type="error" :closable="false" />
            <el-alert v-else-if="diagnostics && diagnostics.sample_state !== 'ready'"
              :title="sampleMessages[diagnostics.sample_state] || '实时状态待核对'" type="warning" :closable="false" />
            <template v-else-if="diagnostics?.transport">
              <dl class="mysql-runtime-properties">
                <dt>TCP 加密要求</dt><dd>{{ diagnostics.transport.required === undefined ? '待核对' : diagnostics.transport.required ? '必须使用 TLS' : '实例未强制使用 TLS' }}</dd>
                <dt>当前 TLS 协议</dt><dd>{{ diagnostics.transport.protocols?.join('、') || '未采集' }}</dd>
                <dt>服务端证书</dt><dd>{{ certificateStatus || '有效期未核对' }}</dd>
                <dt>证书生效时间</dt><dd>{{ diagnostics.transport.not_before ? formatPanelDateTime(diagnostics.transport.not_before) : '未采集' }}</dd>
                <dt>证书到期时间</dt><dd>{{ diagnostics.transport.not_after ? formatPanelDateTime(diagnostics.transport.not_after) : '未采集' }}</dd>
                <dt>采样时间</dt><dd>{{ formatPanelDateTime(diagnostics.sampled_at) }}</dd>
              </dl>
              <p>本机 Unix 套接字连接不需要 TLS。</p>
            </template>
            <el-empty v-else-if="diagnostics" description="该实例未返回 TLS 状态" :image-size="52" />
          </div>
          <MySQLTuningManager v-if="canManageTransport" :api="api" :instance="current.id" :release="current.release_id"
            :active="visible && tab === 'transport' && !busy" transport-only
            :transport-usable="certificateStatus === '有效期内' && !!diagnostics?.transport?.protocols?.length"
            @saved="transportRevision++" />

        </el-tab-pane>
      </el-tabs>
      <el-empty v-else-if="inventory?.servers.length && preferredRelease" :description="`没有绑定 ${preferredRelease} 的受管实例，可从上方选择实际实例`" :image-size="64" />
      <el-empty v-else-if="inventory" description="尚无受管 MySQL 实例，可进入数据库管理创建" :image-size="64" />
    </div>
    </ServiceWindow>
  </el-dialog>
</template>

<style scoped>
.mysql-runtime-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.mysql-runtime-toolbar :deep(.el-select) { flex: 1 1 220px; }
.mysql-runtime-toolbar :deep(.el-button) { margin: 0; }
.mysql-runtime-content { min-height: 200px; }
.mysql-runtime-properties { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 8px 16px; }
.mysql-runtime-properties dt { color: var(--el-text-color-secondary); }
.mysql-runtime-properties dd { margin: 0; overflow-wrap: anywhere; }
.mysql-diagnostics .mysql-runtime-toolbar :deep(.el-input) { max-width: 24rem; }
.mysql-diagnostics { min-height: 140px; }
.mysql-diagnostic-columns { display: grid; grid-template-columns: repeat(auto-fit,minmax(min(250px,100%),1fr)); gap: 16px; }
.mysql-diagnostics pre { white-space: pre-wrap; overflow-wrap: anywhere; max-height: 220px; overflow: auto; padding: 12px; background: var(--el-fill-color-light); }
@media (max-width: 560px) {
  .mysql-runtime-tabs :deep(.el-tabs__item) { padding-inline: 8px; }
}
</style>
