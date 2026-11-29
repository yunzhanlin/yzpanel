<script setup lang="ts">
import { formatPanelDateTime } from "./panelTime";
import loadReferenceTile from "./assets/reference-monitor/load.png";
import connectionsReferenceTile from "./assets/reference-monitor/connections.png";
import { computed, onMounted, onUnmounted, ref } from "vue";
import { ElMessage } from "element-plus";
import {
  ArrowRight,
  ArrowDown,
  CircleCheckFilled,
  WarningFilled,
  Histogram,
  Odometer,
  Share,
  Coin,
  Cpu,
  RefreshRight,
} from "@element-plus/icons-vue";
import {
  monitorCurrentValue,
  monitorSampleFresh,
  monitorMetricValue,
} from "./monitorCurrent";
import MonitorHistoryChart from "./MonitorHistoryChart.vue";
import { createMonitorPoller } from "./monitorRefresh";
import { monitorCPUDescription, type MonitorCPU } from "./serverSummary";
import {
  processNetworkValue,
  processNetworkTotal,
  processNetworkState,
} from "./monitorProcessNetwork";
import {
  historyMaximum,
  historyRateScale,
  historySegments,
  historyValue,
  historyArea,
  type MonitorHistoryPoint as Point,
} from "./monitorHistory";
interface Settings {
  retention_days: number;
  cpu_threshold: number;
  memory_threshold: number;
  disk_threshold: number;
  trigger_seconds: number;
  recovery_seconds: number;
  revision: number;
  updated_at: string;
  load_threshold: number;
  tcp_threshold: number;
  disk_io_threshold: number;
  network_threshold: number;
  network_bandwidth_mbps: number;
  network_interface: string;
}
interface Alert {
  id: string;
  metric: string;
  state: string;
  started_at: number;
  last_observed_at: number;
  resolved_at?: number;
  peak: number;
  threshold: number;
  acknowledged_at?: number;
}
interface Event {
  id: number;
  alert_id: string;
  kind: string;
  value: number;
  created_at: number;
}
interface ServiceStatus {
  kind: string;
  resource_id: string;
  label: string;
  expected_state: "active" | "inactive";
  actual_state: "active" | "inactive" | "failed" | "unknown";
  detail: string;
  checked_at: number;
}
interface MonitorProcess {
  pid: number;
  name: string;
  cpu_percent: number;
  memory: number;
  read_rate: number;
  write_rate: number;
  state: string;
  start_time?: number;
  cpu_available?: boolean;
  io_available?: boolean;
  network_rx_rate?: number | null;
  network_tx_rate?: number | null;
  network_state?: string;
}
const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
}>();
const points = ref<Point[]>([]),
  settings = ref<Settings>(),
  draft = ref<Settings>(),
  alerts = ref<Alert[]>([]),
  events = ref<Event[]>([]),
  services = ref<ServiceStatus[]>([]),
  processes = ref<MonitorProcess[]>([]),
  processListOpen = ref(false),
  processDetailOpen = ref(false),
  processDetail = ref<MonitorProcess | null>(null),
  processDetailAt = ref(0),
  processDetailStale = ref(false),
  tcpConnections = ref<number | null>(null),
  processSort = ref<"cpu" | "memory" | "disk" | "network">("cpu"),
  networkScope = ref(""),
  processLoading = ref(false),
  range = ref("1h"),
  error = ref(""),
  busy = ref(false),
  settingsOpen = ref(false),
  servicesOpen = ref(false),
  inspectionAt = ref<number | null>(null),
  alertListOpen = ref(false),
  alertDetailOpen = ref(false),
  alertFilter = ref("all"),
  selectedAlertID = ref(""),
  acknowledgingID = ref("");
const currentPoint = ref<Point | null>(null);
const cpuFacts = ref<MonitorCPU | null>(null);
const cpuDescription = computed(() => monitorCPUDescription(cpuFacts.value, generatedAt.value, elapsed.value));
const hasCurrent = ref(false);
const generatedAt = ref("");
const responseAt = ref(0);
const elapsed = ref(0);
const refreshSeconds = ref(30);
const refreshOptions = [15, 30, 60, 0];
const primaryRanges = [
  ["1h", "1小时"],
  ["24h", "24小时"],
  ["7d", "7天"],
];
const extraRanges = [
  ["6h", "6小时"],
  ["30d", "30天"],
];
const metricNames: Record<string, string> = {
  cpu: "CPU 使用率",
  memory: "内存使用率",
  disk: "数据盘使用率",
  load: "系统负载",
  tcp: "在线连接数",
  disk_io: "磁盘 IO 使用率",
  network: "网络带宽使用率",
  collector: "指标采集服务",
};
const eventNames: Record<string, string> = {
  triggered: "触发告警",
  resolved: "恢复正常",
  acknowledged: "管理员已确认",
};
const activeAlerts = computed(() =>
  alerts.value.filter((v) => v.state === "active"),
);
const recentAlerts = computed(() =>
  [...alerts.value].sort((a, b) => alertTime(b) - alertTime(a)).slice(0, 5),
);
const filteredAlerts = computed(() =>
  [...alerts.value]
    .filter(
      (alert) =>
        alertFilter.value === "all" || alert.state === alertFilter.value,
    )
    .sort((a, b) => alertTime(b) - alertTime(a)),
);
const selectedAlert = computed(() =>
  alerts.value.find((alert) => alert.id === selectedAlertID.value),
);
const selectedEvents = computed(() =>
  events.value
    .filter((event) => event.alert_id === selectedAlertID.value)
    .sort((a, b) => b.created_at - a.created_at || b.id - a.id),
);
function alertTime(alert: Alert) {
  return alert.state === "resolved" && alert.resolved_at
    ? alert.resolved_at
    : alert.started_at;
}
function alertTitle(alert: Alert) {
  const name = metricName(alert.metric);
  if (alert.state === "resolved") return `${name}恢复正常`;
  return numericMetric(alert.metric)
    ? `${name}达到 ${monitorMetricValue(alert.metric, alert.threshold)}`
    : `${name}异常`;
}
function alertDescription(alert: Alert) {
  if (alert.state === "resolved") {
    const resolved = events.value
      .filter(
        (event) => event.alert_id === alert.id && event.kind === "resolved",
      )
      .sort((a, b) => b.created_at - a.created_at || b.id - a.id)[0];
    return resolved && numericMetric(alert.metric)
      ? `恢复时读数：${monitorMetricValue(alert.metric, resolved.value)}`
      : "已持续恢复正常";
  }
  return numericMetric(alert.metric)
    ? `告警峰值：${monitorMetricValue(alert.metric, alert.peak)}`
    : alert.metric.startsWith("service:")
      ? "期望状态与实际状态持续不一致"
      : "指标执行服务持续无法连接";
}
function showAlert(alert: Alert) {
  selectedAlertID.value = alert.id;
  alertDetailOpen.value = true;
}
const alertDate = (seconds: number, precise = false) =>
  formatPanelDateTime(seconds * 1000, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    ...(precise ? { second: "2-digit" as const } : {}),
  }).replaceAll("/", "-");
const serviceProblems = computed(() =>
  services.value.filter(
    (v) => v.actual_state === "unknown" || v.actual_state !== v.expected_state,
  ),
);
const serviceGroups = computed(() =>
  ["nginx", "php", "mysql"].map((kind) => ({
    kind,
    label: { nginx: "Nginx", php: "PHP-FPM", mysql: "MySQL" }[kind],
    items: services.value.filter((v) => v.kind === kind),
  })),
);
const latestRaw = computed(() =>
  hasCurrent.value
    ? currentPoint.value
    : [...points.value].reverse().find((v) => v.samples > v.failures),
);
const fresh = computed(() =>
  monitorSampleFresh(latestRaw.value, generatedAt.value, elapsed.value),
);
const latest = computed(() =>
  fresh.value &&
  latestRaw.value &&
  latestRaw.value.samples > latestRaw.value.failures
    ? latestRaw.value
    : null,
);
const currentTCP = computed(() =>
  hasCurrent.value
    ? latest.value?.tcp_connections
    : fresh.value
      ? tcpConnections.value
      : null,
);
const failureCount = computed(() =>
  points.value.reduce((n, v) => n + v.failures, 0),
);
const thresholdRows = computed(() => [
  {
    metric: "cpu",
    key: "cpu_percent",
    label: "CPU 使用率",
    threshold: settings.value?.cpu_threshold,
    icon: Cpu,
    tone: "green",
  },
  {
    metric: "memory",
    key: "memory_percent",
    label: "内存使用率",
    threshold: settings.value?.memory_threshold,
    icon: Coin,
    tone: "blue",
  },
  {
    metric: "disk",
    key: "disk_percent",
    label: "磁盘使用率",
    threshold: settings.value?.disk_threshold,
    icon: Coin,
    tone: "purple",
  },
  {
    metric: "load",
    key: "load_1",
    label: "系统负载",
    threshold: settings.value?.load_threshold,
    icon: Odometer,
    tone: "orange",
  },
  {
    metric: "tcp",
    key: "tcp_connections",
    label: "在线连接数",
    threshold: settings.value?.tcp_threshold,
    icon: Share,
    tone: "green",
  },
  {
    metric: "disk_io",
    key: "disk_io_percent",
    label: "磁盘 IO 使用率",
    threshold: settings.value?.disk_io_threshold,
    icon: Coin,
    tone: "blue",
  },
  {
    metric: "network",
    key: "network_percent",
    label: "网络带宽使用率",
    threshold: settings.value?.network_threshold,
    icon: Histogram,
    tone: "blue",
  },
]);
function thresholdState(row: (typeof thresholdRows.value)[number]) {
  if (activeAlerts.value.some((a) => a.metric === row.metric))
    return { text: "告警", tone: "alarm" };
  if (!fresh.value && latestRaw.value)
    return { text: "待更新", tone: "unknown" };
  const value = monitorCurrentValue(
    latestRaw.value,
    row.key as keyof Point,
    generatedAt.value,
    elapsed.value,
  );
  if (value == null || row.threshold == null)
    return {
      text:
        row.metric === "network" &&
        hasCurrent.value &&
        latest.value &&
        !settings.value?.network_bandwidth_mbps
          ? "待配置"
          : "待采样",
      tone: "unknown",
    };
  return value >= row.threshold
    ? { text: "超阈值", tone: "pending" }
    : { text: "正常", tone: "" };
}
const numericMetric = (metric: string) =>
  ["cpu", "memory", "disk", "load", "tcp", "disk_io", "network"].includes(
    metric,
  );
const thresholdText = (metric: string, value: number | undefined) =>
  value == null
    ? "—"
    : metric === "load"
      ? value.toFixed(2)
      : metric === "tcp"
        ? value.toLocaleString("zh-CN")
        : value + "%";
const rankedProcesses = computed(() =>
  processes.value
    .slice()
    .sort((a, b) =>
      processSort.value === "network"
        ? (processNetworkTotal(b, networkScope.value) ?? -1) -
            (processNetworkTotal(a, networkScope.value) ?? -1) || a.pid - b.pid
        : processSort.value === "memory"
          ? b.memory - a.memory
          : processSort.value === "disk"
            ? b.read_rate + b.write_rate - a.read_rate - a.write_rate
            : b.cpu_percent - a.cpu_percent,
    ),
);
interface ProcessSnapshot {
  processes: MonitorProcess[];
  tcp_connections: number | null;
  partial?: boolean;
  display_limited?: boolean;
  sample_limit?: number;
  display_limit?: number;
  sampled_processes?: number;
  displayed_processes?: number;
}
const processSnapshot = ref<ProcessSnapshot>();
const processSampleStale = ref(true);
function processCPU(process:MonitorProcess) {return process.cpu_available===true && Number.isFinite(process.cpu_percent) && process.cpu_percent>=0?process.cpu_percent.toFixed(1)+'%':'未知';}
function processIO(process:MonitorProcess,key:'read_rate'|'write_rate') {return process.io_available===true && Number.isFinite(process[key]) && process[key]>=0?bytes(process[key]):'未知';}
function sameProcessIdentity(current:MonitorProcess, previous:MonitorProcess) {
  return current.pid===previous.pid && current.name===previous.name && typeof current.start_time==='number' && current.start_time>0 && Number.isSafeInteger(current.start_time) && current.start_time===previous.start_time;
}
function processSnapshotLabel(snapshot?:ProcessSnapshot) {
  if(!snapshot || !Array.isArray(snapshot.processes) || snapshot.sample_limit!==2000 || snapshot.display_limit!==500 || !Number.isSafeInteger(snapshot.sampled_processes) || !Number.isSafeInteger(snapshot.displayed_processes) || snapshot.sampled_processes!<snapshot.displayed_processes! || snapshot.sampled_processes!>2000 || snapshot.displayed_processes!<0 || snapshot.displayed_processes!>500 || snapshot.displayed_processes!==snapshot.processes.length || typeof snapshot.partial!=='boolean' || typeof snapshot.display_limited!=='boolean' || snapshot.display_limited!==(snapshot.displayed_processes!<snapshot.sampled_processes!) || (snapshot.display_limited || snapshot.sampled_processes===2000) && !snapshot.partial) return '采样范围暂不可核对，不能据此判断全部进程状态。';
  return `本次采样 ${snapshot.sampled_processes} 条，返回 ${snapshot.displayed_processes} 条${snapshot.partial?'，属于部分结果':''}；采样上限 2000 条、返回上限 500 条，并非原子全量快照。`;
}
const processSamplingNote = computed(()=>`${processSampleStale.value?'当前采样未取得或已失效，现有记录不可当作实时状态。 ':''}${processSnapshotLabel(processSnapshot.value)}`);
const sortedProcesses = computed(() => rankedProcesses.value.slice(0, 5));
const memorySize = (value: number) =>
  value >= 1073741824
    ? (value / 1073741824).toFixed(1) + " GiB"
    : value >= 1048576
      ? (value / 1048576).toFixed(1) + " MiB"
      : value >= 1024
        ? (value / 1024).toFixed(1) + " KiB"
        : value + " B";
const processState = (value: string) =>
  value === "R"
    ? "运行中"
    : value === "S" || value === "I"
      ? "休眠"
      : value === "D"
        ? "等待 IO"
        : value === "Z"
          ? "僵尸"
          : value;
function showProcess(process: MonitorProcess) {
  processListOpen.value = false;
  processDetail.value = { ...process };
  processDetailAt.value = Date.now();
  processDetailStale.value = false;
  processDetailOpen.value = true;
}
function setProcessSort(value: string) {
  if (
    (value === "cpu" ||
      value === "memory" ||
      value === "disk" ||
      value === "network") &&
    processSort.value !== value
  ) {
    processSort.value = value;
    processes.value = [];
    void refresh();
  }
}
const bytes = (v: number | null | undefined) => {
  const n = v || 0;
  return n >= 1048576
    ? (n / 1048576).toFixed(1) + " MiB/s"
    : n >= 1024
      ? (n / 1024).toFixed(1) + " KiB/s"
      : n.toFixed(0) + " B/s";
};
const percent = (v: number | null | undefined) =>
  v == null ? "—" : Math.max(0, Math.min(100, v)).toFixed(1) + "%";
const serviceState = (value: string) =>
  ({ active: "运行中", inactive: "已停止", failed: "失败", unknown: "未知" })[
    value
  ] || value;
function metricName(metric: string) {
  if (!metric.startsWith("service:")) return metricNames[metric] || metric;
  const service = services.value.find(
    (v) => `service:${v.kind}:${v.resource_id}` === metric,
  );
  return service ? `${service.label} 状态` : "受管服务状态";
}
const percentMetric = (metric: string) =>
  ["cpu", "memory", "disk", "disk_io", "network"].includes(metric);
const date = (seconds: number) =>
  formatPanelDateTime(seconds * 1000, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
const memoryScale = computed(() =>
  historyMaximum(
    points.value,
    ["memory_total", "memory_used", "memory_available"],
    1e9,
  ),
);
const networkScale = computed(() =>
  historyRateScale(
    historyMaximum(points.value, ["network_rx_rate", "network_tx_rate"], 1),
  ),
);
const diskIOScale = computed(() =>
  historyRateScale(
    historyMaximum(points.value, ["disk_read_rate", "disk_write_rate"], 1),
  ),
);
const rateUnit = (scale: number) =>
  scale >= 1e6
    ? { label: "MB/s", scale: 1e6 }
    : scale >= 1e3
      ? { label: "KB/s", scale: 1e3 }
      : { label: "B/s", scale: 1 };
const capacityPair = (
  used: number | null | undefined,
  total: number | null | undefined,
) =>
  used == null || total == null
    ? latestRaw.value && !fresh.value
      ? "读数已过期"
      : "容量采样待积累"
    : `${(used / 1e9).toLocaleString("zh-CN", { maximumFractionDigits: 1 })} / ${(total / 1e9).toLocaleString("zh-CN", { maximumFractionDigits: 1 })} GB`;
function networkBytes(
  process: MonitorProcess,
  key: "network_rx_rate" | "network_tx_rate",
) {
  const value = processNetworkValue(process, key, networkScope.value);
  return value == null ? "—" : bytes(value);
}
function sparkline(
  field:
    | "cpu_percent"
    | "memory_percent"
    | "disk_percent"
    | "load_1"
    | "tcp_connections",
) {
  const recent = points.value.slice(-24),
    values = recent
      .map((point) => historyValue(point, field))
      .filter((value): value is number => value != null);
  if (!values.length) return [];
  const minimum = Math.min(...values),
    maximum = Math.max(...values),
    span = Math.max(maximum - minimum, Math.abs(maximum) * 0.02, 0.01);
  const floor = Math.max(0, minimum - span * 0.2),
    scale = maximum + span * 0.2 - floor;
  return historySegments(
    recent.map((point) => ({
      ...point,
      [field]:
        historyValue(point, field) == null
          ? null
          : historyValue(point, field)! - floor,
    })),
    field,
    scale,
  );
}
let refreshGeneration = 0;
let refreshInFlight: Promise<void> | null = null;
function refresh(): Promise<void> {
  ++refreshGeneration;
  if (!refreshInFlight)
    refreshInFlight = drainRefreshes().finally(() => {
      refreshInFlight = null;
    });
  return refreshInFlight;
}
async function drainRefreshes() {
  processLoading.value = true;
  try {
    for (;;) {
      const generation = refreshGeneration;
      const requestedSort = processSort.value;
      try {
        const [history, alertData, serviceData, processData] =
          await Promise.all([
            props.api<{
              points: Point[];
              settings: Settings;
              current?: Point | null;
              generated_at: string;
            }>(`/monitor/history?range=${range.value}`),
            props.api<{ alerts: Alert[]; events: Event[] }>("/monitor/alerts"),
            props.api<{ services: ServiceStatus[] }>("/monitor/services"),
            props.api<{
              processes: MonitorProcess[];
              tcp_connections: number | null;
              network_scope?: string;
              cpu?: MonitorCPU | null;
              partial?: boolean; display_limited?: boolean; sample_limit?: number; display_limit?: number; sampled_processes?: number; displayed_processes?: number;
            }>(`/monitor/processes?sort=${requestedSort}`),
          ]);
        if (generation !== refreshGeneration) continue;
        points.value = history.points;
        hasCurrent.value = Object.prototype.hasOwnProperty.call(
          history,
          "current",
        );
        currentPoint.value = history.current ?? null;
        generatedAt.value = history.generated_at;
        responseAt.value = performance.now();
        elapsed.value = 0;
        settings.value = history.settings;
        alerts.value = alertData.alerts;
        events.value = alertData.events;
        services.value = serviceData.services;
        processes.value = processData.processes;
        processSnapshot.value = processData;
        processSampleStale.value = false;
        cpuFacts.value = processData.cpu ?? null;
        networkScope.value = processData.network_scope ?? "";
        if (processDetailOpen.value && processDetail.value) {
          const current = processData.processes.find(
            (item) => sameProcessIdentity(item,processDetail.value!),
          );
          processDetailStale.value = !current;
          if (current) {
            processDetail.value = { ...current };
            processDetailAt.value = Date.now();
          }
        }
        tcpConnections.value = processData.tcp_connections;
        error.value = "";
      } catch (e) {
        if (generation !== refreshGeneration) continue;
        processSampleStale.value = true;
        if (processDetail.value) processDetailStale.value = true;
        cpuFacts.value = null;
        error.value = (e as Error).message;
      }
      if (generation === refreshGeneration) break;
    }
  } finally {
    processLoading.value = false;
  }
}
function editSettings() {
  draft.value = settings.value
    ? {
        ...settings.value,
        load_threshold: settings.value.load_threshold ?? 5,
        tcp_threshold: settings.value.tcp_threshold ?? 1000,
        disk_io_threshold: settings.value.disk_io_threshold ?? 80,
        network_threshold: settings.value.network_threshold ?? 80,
        network_bandwidth_mbps: settings.value.network_bandwidth_mbps ?? 0,
        network_interface: settings.value.network_interface ?? "",
      }
    : undefined;
  settingsOpen.value = true;
}
function chooseRange(value: string) {
  range.value = value;
  void refresh();
}
async function saveSettings() {
  if (!draft.value || busy.value) return;
  busy.value = true;
  try {
    settings.value = await props.api<Settings>(
      "/monitor/settings",
      "PUT",
      draft.value,
    );
    settingsOpen.value = false;
    await refresh();
    ElMessage.success("监控阈值和保留周期已保存");
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    busy.value = false;
  }
}
async function acknowledge(alert: Alert) {
  if (acknowledgingID.value || alert.acknowledged_at) return;
  acknowledgingID.value = alert.id;
  try {
    await props.api(`/monitor/alerts/${alert.id}/acknowledge`, "POST", {});
    await refresh();
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    acknowledgingID.value = "";
  }
}
const poller = createMonitorPoller(() => refreshInFlight ?? refresh());
function chooseRefresh(value: number) {
  if (!refreshOptions.includes(value)) return;
  refreshSeconds.value = value;
  poller.setIntervalSeconds(value);
}
let clockTimer: ReturnType<typeof setInterval>;
onMounted(() => {
  void refresh();
  poller.setIntervalSeconds(refreshSeconds.value);
  clockTimer = setInterval(() => {
    elapsed.value = Math.max(0, performance.now() - responseAt.value);
  }, 1000);
});
onUnmounted(() => {
  poller.dispose();
  clearInterval(clockTimer);
});
defineExpose({ refresh });
</script>

<template>
  <div class="monitor-page">
    <el-alert
      v-if="error"
      :title="error"
      type="error"
      :closable="false"
      show-icon
    />
    <section class="panel-card monitor-toolbar">
      <div>
        <h2>资源历史</h2>
        <p>
          后台每 15 秒采集，关闭浏览器后仍持续记录；折线断开表示没有可信样本。
        </p>
      </div>
      <div class="monitor-actions">
        <div class="monitor-range-tabs" role="group" aria-label="历史范围">
          <button
            v-for="item in primaryRanges"
            :key="item[0]"
            type="button"
            :class="{ active: range === item[0] }"
            :aria-pressed="range === item[0]"
            @click="chooseRange(item[0])"
          >
            {{ item[1] }}
          </button>
          <el-dropdown trigger="click" @command="chooseRange">
            <button
              type="button"
              class="monitor-more-range"
              aria-label="更多历史范围"
            >
              {{ extraRanges.find((item) => item[0] === range)?.[1] }}
              <el-icon><ArrowDown /></el-icon>
            </button>
            <template #dropdown
              ><el-dropdown-menu>
                <el-dropdown-item
                  v-for="item in extraRanges"
                  :key="item[0]"
                  :command="item[0]"
                  >{{ item[1] }}</el-dropdown-item
                >
              </el-dropdown-menu></template
            >
          </el-dropdown>
        </div>
        <div class="monitor-refresh-controls">
          <button
            type="button"
            class="monitor-refresh-now"
            aria-label="刷新监控数据"
            :disabled="processLoading"
            @click="refresh"
          >
            <el-icon :class="{ 'is-loading': processLoading }"
              ><RefreshRight
            /></el-icon>
          </button>
          <el-dropdown trigger="click" @command="chooseRefresh">
            <button
              type="button"
              class="monitor-auto-refresh"
              aria-label="设置监控自动刷新"
            >
              {{
                refreshSeconds
                  ? `自动刷新：${refreshSeconds} 秒`
                  : "自动刷新：已暂停"
              }}
              <el-icon><ArrowDown /></el-icon>
            </button>
            <template #dropdown
              ><el-dropdown-menu>
                <el-dropdown-item
                  v-for="seconds in refreshOptions"
                  :key="seconds"
                  :command="seconds"
                >
                  <el-icon v-if="seconds === refreshSeconds"
                    ><CircleCheckFilled
                  /></el-icon>
                  {{ seconds ? `${seconds} 秒` : "暂停页面刷新" }}
                </el-dropdown-item>
                <el-dropdown-item divided disabled
                  >后台采样和告警继续运行</el-dropdown-item
                >
              </el-dropdown-menu></template
            >
          </el-dropdown>
        </div>
      </div>
    </section>
    <div class="monitor-summary">
      <article class="panel-card">
        <span class="monitor-summary-icon green"
          ><i class="monitor-stat-symbol cpu" aria-hidden="true"
        /></span>
        <div>
          <small>CPU 使用率</small
          ><strong>{{ percent(latest?.cpu_percent) }}</strong
          ><span class="monitor-cpu-description" :title="cpuDescription.title">
            <template v-if="cpuDescription.frequency"><span>{{ cpuDescription.cores }} ·</span><span class="monitor-cpu-frequency">{{ cpuDescription.frequency }}</span></template>
            <template v-else>{{ cpuDescription.label }}</template>
          </span>
        </div>
        <svg
          class="monitor-sparkline"
          viewBox="0 0 760 160"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <template v-for="(line, n) in sparkline('cpu_percent')" :key="n">
            <path
              v-if="historyArea(line)"
              :d="historyArea(line)!"
              fill="#08a856"
              fill-opacity=".12"
            />
            <polyline
              :points="line"
              fill="none"
              stroke="#08a856"
              stroke-width="1.3"
              vector-effect="non-scaling-stroke"
            />
          </template>
        </svg>
      </article>
      <article class="panel-card">
        <span class="monitor-summary-icon blue"
          ><i class="monitor-stat-symbol database" aria-hidden="true"
        /></span>
        <div>
          <small>内存使用率</small
          ><strong>{{ percent(latest?.memory_percent) }}</strong
          ><span>{{
            capacityPair(latest?.memory_used, latest?.memory_total)
          }}</span>
        </div>
        <svg
          class="monitor-sparkline"
          viewBox="0 0 760 160"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <template v-for="(line, n) in sparkline('memory_percent')" :key="n">
            <path
              v-if="historyArea(line)"
              :d="historyArea(line)!"
              fill="#1975e8"
              fill-opacity=".12"
            />
            <polyline
              :points="line"
              fill="none"
              stroke="#1975e8"
              stroke-width="1.3"
              vector-effect="non-scaling-stroke"
            />
          </template>
        </svg>
      </article>
      <article class="panel-card">
        <span class="monitor-summary-icon purple"
          ><i class="monitor-stat-symbol database" aria-hidden="true"
        /></span>
        <div>
          <small>磁盘使用率</small
          ><strong>{{ percent(latest?.disk_percent) }}</strong
          ><span>{{
            capacityPair(latest?.disk_used, latest?.disk_total)
          }}</span>
        </div>
        <svg
          class="monitor-sparkline"
          viewBox="0 0 760 160"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <template v-for="(line, n) in sparkline('disk_percent')" :key="n">
            <path
              v-if="historyArea(line)"
              :d="historyArea(line)!"
              fill="#823de2"
              fill-opacity=".12"
            />
            <polyline
              :points="line"
              fill="none"
              stroke="#823de2"
              stroke-width="1.3"
              vector-effect="non-scaling-stroke"
            />
          </template>
        </svg>
      </article>
      <article class="panel-card">
        <span class="monitor-summary-icon monitor-reference-tile" aria-hidden="true">
          <img :src="loadReferenceTile" alt="" width="60" height="60" />
        </span>
        <div>
          <small>系统负载</small
          ><strong>{{ latest?.load_1?.toFixed(2) || "—" }}</strong
          ><span>1 分钟平均负载</span>
        </div>
        <svg
          class="monitor-sparkline"
          viewBox="0 0 760 160"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <template v-for="(line, n) in sparkline('load_1')" :key="n">
            <path
              v-if="historyArea(line)"
              :d="historyArea(line)!"
              fill="#f16a24"
              fill-opacity=".12"
            />
            <polyline
              :points="line"
              fill="none"
              stroke="#f16a24"
              stroke-width="1.3"
              vector-effect="non-scaling-stroke"
            />
          </template>
        </svg>
      </article>
      <article class="panel-card">
        <span class="monitor-summary-icon monitor-reference-tile" aria-hidden="true">
          <img :src="connectionsReferenceTile" alt="" width="60" height="60" />
        </span>
        <div>
          <small>在线连接数</small><strong>{{ currentTCP ?? "—" }}</strong
          ><span>TCP 已建立连接</span>
        </div>
        <svg
          class="monitor-sparkline"
          viewBox="0 0 760 160"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <template v-for="(line, n) in sparkline('tcp_connections')" :key="n">
            <path
              v-if="historyArea(line)"
              :d="historyArea(line)!"
              fill="#00ae55"
              fill-opacity=".12"
            />
            <polyline
              :points="line"
              fill="none"
              stroke="#00ae55"
              stroke-width="1.3"
              vector-effect="non-scaling-stroke"
            />
          </template>
        </svg>
      </article>
    </div>
    <MonitorHistoryChart
      v-model:inspection-at="inspectionAt"
      class="monitor-chart-card cpu-chart-card"
      title="CPU 使用率"
      :points="points"
      :range="range"
      :scale="100"
      unit="%"
      percent
      :series="[
        { key: 'cpu_percent', label: '总使用率', color: '#00ae55' },
        { key: 'cpu_user_percent', label: '用户态', color: '#1677ff' },
        { key: 'cpu_system_percent', label: '系统态', color: '#ff6a1a' },
      ]"
    />
    <MonitorHistoryChart
      v-model:inspection-at="inspectionAt"
      class="monitor-chart-card memory-chart-card"
      title="内存使用趋势"
      :points="points"
      :range="range"
      :scale="memoryScale"
      :unit-scale="1e9"
      unit="GB"
      :series="[
        { key: 'memory_used', label: '已使用', color: '#00ae55' },
        { key: 'memory_available', label: '可用', color: '#087bff' },
      ]"
      empty-text="暂无可信容量样本，请等待后台采样。"
    />
    <MonitorHistoryChart
      v-model:inspection-at="inspectionAt"
      class="monitor-chart-card disk-chart-card"
      title="磁盘 IO"
      :points="points"
      :range="range"
      :scale="diskIOScale"
      :unit="rateUnit(diskIOScale).label"
      :unit-scale="rateUnit(diskIOScale).scale"
      :series="[
        { key: 'disk_read_rate', label: '读取', color: '#00ae55' },
        { key: 'disk_write_rate', label: '写入', color: '#087bff' },
      ]"
    />
    <MonitorHistoryChart
      v-model:inspection-at="inspectionAt"
      class="monitor-chart-card network-chart-card"
      title="网络上下行"
      :points="points"
      :range="range"
      :scale="networkScale"
      :unit="rateUnit(networkScale).label"
      :unit-scale="rateUnit(networkScale).scale"
      :series="[
        { key: 'network_tx_rate', label: '上行', color: '#00ae55' },
        { key: 'network_rx_rate', label: '下行', color: '#087bff' },
      ]"
    />
    <section class="panel-card monitor-process-card">
      <div class="monitor-process-heading">
        <h2>进程排行</h2>
        <div>
          <button
            v-for="item in [
              { id: 'cpu', label: '按 CPU' },
              { id: 'memory', label: '按内存' },
              { id: 'disk', label: '按磁盘' },
              { id: 'network', label: '按网络' },
            ]"
            :key="item.id"
            :class="{ active: processSort === item.id }"
            :aria-pressed="processSort === item.id"
            @click="setProcessSort(item.id)"
          >
            {{ item.label }}</button
          ><button class="monitor-text-button" @click="processListOpen = true">
            查看更多 ›
          </button>
        </div>
      </div>
      <div
        class="monitor-process-scroll"
        tabindex="0"
        role="region"
        aria-label="进程排行，可左右滚动"
      >
        <table class="monitor-process-table">
          <colgroup>
            <col class="process-index-column" />
            <col class="process-name-column" />
            <col class="process-pid-column" />
            <col class="process-cpu-column" />
            <col class="process-memory-column" />
            <col class="process-rate-column" />
            <col class="process-state-column" />
            <col class="process-action-column" />
          </colgroup>
          <thead>
            <tr>
              <th>#</th>
              <th>进程名</th>
              <th>PID</th>
              <th>CPU 使用率</th>
              <th>内存使用</th>
              <th
                :title="
                  processSort === 'network'
                    ? '仅统计两次采样持续存在的 TCP 连接，不含 UDP 或连接建立/关闭期间流量'
                    : ''
                "
              >
                {{
                  processSort === "network" ? "TCP 下行 / 上行" : "读取/写入"
                }}
              </th>
              <th>状态</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(process, index) in sortedProcesses" :key="process.pid">
              <td>{{ index + 1 }}</td>
              <td>
                <button
                  class="monitor-process-name"
                  :title="process.name"
                  :aria-label="`查看进程 ${process.name}（PID ${process.pid}）`"
                  @click="showProcess(process)"
                >{{ process.name }}</button>
              </td>
              <td>{{ process.pid }}</td>
              <td>
                <span class="monitor-cpu-bar"
                  ><i
                    :style="{ width: `${process.cpu_available === true && Number.isFinite(process.cpu_percent) ? Math.max(0,Math.min(100, process.cpu_percent)) : 0}%` }"
                  ></i></span
                >{{ processCPU(process) }}
              </td>
              <td>{{ memorySize(process.memory) }}</td>
              <td
                v-if="processSort === 'network'"
                class="monitor-process-rate"
                :title="`${networkBytes(process, 'network_rx_rate')} / ${networkBytes(process, 'network_tx_rate')} · ${processNetworkState(process, networkScope)}`"
              >
                {{ networkBytes(process, "network_rx_rate") }} /
                {{ networkBytes(process, "network_tx_rate") }}
              </td>
              <td v-else class="monitor-process-rate" :title="`${processIO(process, 'read_rate')} / ${processIO(process, 'write_rate')}`">
                {{ processIO(process, 'read_rate') }} / {{ processIO(process, 'write_rate') }}
              </td>
              <td><span
                class="monitor-process-state"
                :class="{ running: process.state === 'R', waiting: process.state === 'D', zombie: process.state === 'Z' }"
              ><i aria-hidden="true" />{{ processState(process.state) }}</span></td>
              <td><button @click="showProcess(process)">查看</button></td>
            </tr>
            <tr v-if="!sortedProcesses.length">
              <td colspan="8" class="monitor-process-empty">
                {{ processLoading ? "正在读取进程数据" : "当前无进程样本" }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
    <aside class="monitor-side">
      <section class="panel-card monitor-threshold-card">
        <div class="chart-heading">
          <div><h2>告警阈值</h2></div>
          <button class="monitor-text-button" @click="editSettings">
            设置 ›
          </button>
        </div>
        <div class="monitor-threshold-list">
          <div
            v-for="row in thresholdRows"
            :key="row.metric"
            :data-metric="row.metric"
          >
            <span class="monitor-threshold-label"
              ><span v-if="row.metric === 'tcp'" class="monitor-threshold-icon monitor-reference-tile" aria-hidden="true"><img :src="connectionsReferenceTile" alt="" width="60" height="60" /></span><el-icon v-else class="monitor-threshold-icon" :class="row.tone"
                ><component :is="row.icon" /></el-icon
              >{{ row.label }}</span
            >
            <b>≥ {{ thresholdText(row.metric, row.threshold) }}</b>
            <em :class="thresholdState(row).tone">{{
              thresholdState(row).text
            }}</em>
          </div>
        </div>
      </section>
      <section class="panel-card alert-card">
        <div class="chart-heading">
          <h2>最近监控告警</h2>
          <button
            class="monitor-text-button"
            aria-label="查看全部监控告警"
            @click="alertListOpen = true"
          >
            查看更多
            <span
              v-if="activeAlerts.length"
              class="monitor-alert-count"
              :title="`${activeAlerts.length} 个活动告警`"
              >{{ activeAlerts.length }}</span
            >
            <el-icon><ArrowRight /></el-icon>
          </button>
        </div>
        <div v-if="!recentAlerts.length" class="chart-empty">
          暂无告警记录。
        </div>
        <div v-else class="monitor-recent-alerts">
          <button
            v-for="alert in recentAlerts"
            :key="alert.id"
            type="button"
            class="monitor-alert-preview"
            :class="alert.state"
            :aria-label="`查看告警：${alertTitle(alert)}`"
            @click="showAlert(alert)"
          >
            <span class="monitor-alert-icon" aria-hidden="true"
              ><el-icon>
                <WarningFilled
                  v-if="alert.state === 'active'"
                /><CircleCheckFilled v-else /> </el-icon
            ></span>
            <span class="monitor-alert-copy"
              ><strong>{{ alertTitle(alert) }}</strong
              ><small>{{ alertDescription(alert) }}</small></span
            >
            <time :datetime="new Date(alertTime(alert) * 1000).toISOString()">{{
              alertDate(alertTime(alert))
            }}</time>
          </button>
        </div>
      </section>
    </aside>
  </div>
  <el-dialog
    v-model="alertListOpen"
    title="监控告警记录"
    width="min(880px, 96vw)"
    top="6vh"
    class="monitor-alert-dialog"
    append-to-body
  >
    <div class="monitor-alert-toolbar">
      <el-radio-group
        v-model="alertFilter"
        size="small"
        aria-label="告警状态筛选"
      >
        <el-radio-button value="all"
          >全部（{{ alerts.length }}）</el-radio-button
        >
        <el-radio-button value="active"
          >告警中（{{ activeAlerts.length }}）</el-radio-button
        >
        <el-radio-button value="resolved"
          >已恢复（{{ alerts.length - activeAlerts.length }}）</el-radio-button
        >
      </el-radio-group>
      <el-button size="small" @click="refresh">刷新记录</el-button>
    </div>
    <p class="monitor-alert-rule">
      持续超阈值才触发；百分比回落 5 个百分点、负载回落 10%、连接数回落 5%
      后持续恢复。确认仅标记已阅，不会关闭告警。
    </p>
    <div v-if="!filteredAlerts.length" class="chart-empty">
      暂无符合条件的告警。
    </div>
    <article
      v-for="alert in filteredAlerts"
      :key="alert.id"
      class="monitor-alert-history-row"
    >
      <button class="monitor-alert-history-copy" @click="showAlert(alert)">
        <strong>{{ alertTitle(alert) }}</strong
        ><small>{{ alertDescription(alert) }}</small>
        <time>{{ alertDate(alertTime(alert)) }}</time>
      </button>
      <el-button
        v-if="!alert.acknowledged_at"
        size="small"
        :loading="acknowledgingID === alert.id"
        :disabled="!!acknowledgingID"
        @click="acknowledge(alert)"
        >确认告警</el-button
      >
      <el-tag v-else type="info">已确认</el-tag>
    </article>
    <template #footer
      ><el-button @click="alertListOpen = false">关闭</el-button></template
    >
  </el-dialog>
  <el-dialog
    v-model="alertDetailOpen"
    title="监控告警详情"
    width="min(560px, 96vw)"
    top="6vh"
    class="monitor-alert-dialog"
    append-to-body
  >
    <template v-if="selectedAlert">
      <h3 class="monitor-alert-detail-title">
        {{ alertTitle(selectedAlert) }}
      </h3>
      <dl class="monitor-process-detail">
        <dt>状态</dt>
        <dd>{{ selectedAlert.state === "active" ? "告警中" : "已恢复" }}</dd>
        <dt>告警峰值</dt>
        <dd>
          {{ monitorMetricValue(selectedAlert.metric, selectedAlert.peak) }}
        </dd>
        <dt>触发阈值</dt>
        <dd>
          {{
            numericMetric(selectedAlert.metric)
              ? monitorMetricValue(
                  selectedAlert.metric,
                  selectedAlert.threshold,
                )
              : "状态持续异常"
          }}
        </dd>
        <dt>开始时间</dt>
        <dd>{{ alertDate(selectedAlert.started_at, true) }}</dd>
        <dt>最近观测</dt>
        <dd>{{ alertDate(selectedAlert.last_observed_at, true) }}</dd>
        <template v-if="selectedAlert.resolved_at"
          ><dt>恢复时间</dt>
          <dd>{{ alertDate(selectedAlert.resolved_at, true) }}</dd></template
        >
        <dt>确认时间</dt>
        <dd>
          {{
            selectedAlert.acknowledged_at
              ? alertDate(selectedAlert.acknowledged_at, true)
              : "尚未确认"
          }}
        </dd>
      </dl>
      <p class="monitor-alert-rule">
        {{ alertDescription(selectedAlert) }}。确认仅标记已阅，不会关闭告警。
      </p>
      <h4 v-if="selectedEvents.length" class="monitor-alert-event-title">
        最近事件
      </h4>
      <ul v-if="selectedEvents.length" class="monitor-alert-event-list">
        <li v-for="event in selectedEvents" :key="event.id">
          <span
            >{{ eventNames[event.kind] || event.kind }} ·
            {{ monitorMetricValue(selectedAlert.metric, event.value) }}</span
          ><time>{{ alertDate(event.created_at, true) }}</time>
        </li>
      </ul>
    </template>
    <el-empty v-else description="该告警已不在当前保留记录中，请刷新列表" />
    <template #footer
      ><el-button @click="alertDetailOpen = false">关闭</el-button
      ><el-button
        v-if="selectedAlert && !selectedAlert.acknowledged_at"
        type="primary"
        :loading="acknowledgingID === selectedAlert.id"
        :disabled="!!acknowledgingID"
        @click="acknowledge(selectedAlert)"
        >确认告警</el-button
      ></template
    >
  </el-dialog>
  <el-dialog
    v-model="servicesOpen"
    title="受管服务"
    width="min(760px, 96vw)"
    append-to-body
  >
    <section class="panel-card service-card">
      <div class="chart-heading">
        <div>
          <p>核对面板期望状态与实际 systemd 状态，主动停用不会误报。</p>
        </div>
        <el-tag :type="serviceProblems.length ? 'danger' : 'success'">{{
          serviceProblems.length
            ? serviceProblems.length + " 项需核对"
            : services.length + " 项状态一致"
        }}</el-tag>
      </div>
      <div v-if="!services.length" class="chart-empty">暂无受管服务记录。</div>
      <template v-else>
        <details
          v-for="group in serviceGroups"
          v-show="group.items.length"
          :key="group.kind"
          class="service-group"
          :open="
            group.kind === 'nginx' ||
            group.items.some(
              (v) =>
                v.actual_state === 'unknown' ||
                v.actual_state !== v.expected_state,
            )
          "
        >
          <summary>
            <strong>{{ group.label }}</strong
            ><span>{{ group.items.length }} 项</span>
          </summary>
          <div
            v-for="service in group.items"
            :key="service.resource_id"
            class="service-row"
          >
            <div>
              <strong>{{ service.label }}</strong
              ><small
                >{{ service.detail }} · {{ date(service.checked_at) }}</small
              >
            </div>
            <span>期望 {{ serviceState(service.expected_state) }}</span>
            <el-tag
              :type="
                service.actual_state === 'unknown'
                  ? 'warning'
                  : service.actual_state === service.expected_state
                    ? 'success'
                    : 'danger'
              "
              >实际 {{ serviceState(service.actual_state) }}</el-tag
            >
          </div>
        </details>
      </template>
    </section>
    <template #footer
      ><el-button @click="servicesOpen = false">关闭</el-button></template
    >
  </el-dialog>
  <el-dialog
    v-model="processListOpen"
    title="进程列表 · 前 20 项"
    width="min(760px, 96vw)"
    append-to-body
  >
    <p class="monitor-process-note">
      按当前排序展示前 20 条 Linux 实际进程采样，可点击“查看”读取单项详情。 {{ processSamplingNote }}
    </p>
    <p v-if="processSort === 'network'" class="monitor-process-note">
      仅统计两次采样持续存在的 TCP 连接，不含
      UDP、短连接或连接建立/关闭期间流量；共享套接字及未知计数不参与排序。
    </p>
    <el-table
      :data="rankedProcesses.slice(0, 20)"
      max-height="500"
      empty-text="当前无进程样本"
    >
      <el-table-column
        prop="name"
        label="进程名"
        min-width="130"
        show-overflow-tooltip
      />
      <el-table-column prop="pid" label="PID" width="82" />
      <el-table-column label="CPU" width="86"
        ><template #default="scope"
          >{{ scope.row.cpu_percent.toFixed(1) }}%</template
        ></el-table-column
      >
      <el-table-column label="内存" width="105"
        ><template #default="scope">{{
          memorySize(scope.row.memory)
        }}</template></el-table-column
      >
      <el-table-column
        v-if="processSort === 'network'"
        label="TCP 下行 / 上行"
        min-width="180"
        ><template #default="scope"
          >{{ networkBytes(scope.row, "network_rx_rate") }} /
          {{ networkBytes(scope.row, "network_tx_rate") }}</template
        ></el-table-column
      >
      <el-table-column label="状态" width="80"
        ><template #default="scope">{{
          processState(scope.row.state)
        }}</template></el-table-column
      >
      <el-table-column label="操作" width="70"
        ><template #default="scope"
          ><el-button link type="primary" @click="showProcess(scope.row)"
            >查看</el-button
          ></template
        ></el-table-column
      >
    </el-table>
    <template #footer
      ><el-button @click="processListOpen = false">关闭</el-button></template
    >
  </el-dialog>
  <el-dialog
    v-model="processDetailOpen"
    :title="processDetail ? `${processDetail.name} · 进程详情` : '进程详情'"
    width="460px"
    append-to-body
  >
    <template v-if="processDetail">
      <el-alert
        v-if="processDetailStale"
        title="当前启动身份或进程状态无法核对，以下仅是最后一次记录"
        type="warning"
        :closable="false"
      />
      <dl class="monitor-process-detail">
        <dt>进程名</dt>
        <dd>{{ processDetail.name }}</dd>
        <dt>PID</dt>
        <dd>{{ processDetail.pid }}</dd>
        <dt>状态</dt>
        <dd>{{ processState(processDetail.state) }}</dd>
        <dt>CPU 使用率</dt>
        <dd>{{ processCPU(processDetail) }}</dd>
        <dt>内存占用</dt>
        <dd>
          {{ memorySize(processDetail.memory) }} ·
          {{ processDetail.memory.toLocaleString("zh-CN") }} B
        </dd>
        <dt>磁盘读取</dt>
        <dd>{{ processIO(processDetail, 'read_rate') }}</dd>
        <dt>磁盘写入</dt>
        <dd>{{ processIO(processDetail, 'write_rate') }}</dd>
        <dt>TCP 下行</dt>
        <dd>{{ networkBytes(processDetail, "network_rx_rate") }}</dd>
        <dt>TCP 上行</dt>
        <dd>{{ networkBytes(processDetail, "network_tx_rate") }}</dd>
        <dt>网络采样</dt>
        <dd>{{ processNetworkState(processDetail, networkScope) }}</dd>
        <dt>采样时间</dt>
        <dd>{{ formatPanelDateTime(processDetailAt) }}</dd>
      </dl>
      <p class="monitor-process-note">
        CPU 与磁盘速率来自 Linux 进程两次采样，数值可能随刷新变化。TCP
        仅包含两次采样持续存在的连接，不包含
        UDP、短连接或连接建立/关闭期间流量，上行按对端已确认的字节统计，不能代替完整网络流量统计。
      </p>
    </template>
    <template #footer
      ><el-button @click="processDetailOpen = false">关闭</el-button
      ><el-button type="primary" @click="refresh">刷新采样</el-button></template
    >
  </el-dialog>
  <el-dialog
    v-model="settingsOpen"
    title="监控阈值与保留周期"
    width="min(580px, 96vw)"
    top="6vh"
    :close-on-click-modal="!busy"
    :close-on-press-escape="!busy"
    :show-close="!busy"
    class="monitor-settings-dialog"
    destroy-on-close
  >
    <div v-if="draft" class="monitor-settings">
      <el-alert
        title="缩短保留周期后，超出新周期的旧样本会立即清理。"
        type="warning"
        :closable="false"
      />
      <label
        ><span>历史保留天数</span
        ><el-input-number
          controls-position="right"
          v-model="draft.retention_days"
          :min="1"
          :max="30"
      /></label>
      <label
        ><span>CPU 阈值</span
        ><el-input-number
          controls-position="right"
          v-model="draft.cpu_threshold"
          :min="1"
          :max="100"
        /><span class="monitor-settings-unit">%</span></label
      >
      <label
        ><span>内存阈值</span
        ><el-input-number
          controls-position="right"
          v-model="draft.memory_threshold"
          :min="1"
          :max="100"
        /><span class="monitor-settings-unit">%</span></label
      >
      <label
        ><span>数据盘阈值</span
        ><el-input-number
          controls-position="right"
          v-model="draft.disk_threshold"
          :min="1"
          :max="100"
        /><span class="monitor-settings-unit">%</span></label
      >
      <label
        ><span>系统负载阈值</span
        ><el-input-number
          controls-position="right"
          v-model="draft.load_threshold"
          :min="0.01"
          :max="1000000"
          :precision="2"
          :step="0.1"
      /></label>
      <label
        ><span>在线连接数阈值</span
        ><el-input-number
          controls-position="right"
          v-model="draft.tcp_threshold"
          :min="1"
          :max="2000000"
          :precision="0"
        /><span class="monitor-settings-unit">个</span></label
      >
      <label
        ><span>磁盘 IO 阈值</span
        ><el-input-number
          controls-position="right"
          v-model="draft.disk_io_threshold"
          :min="1"
          :max="100"
        /><span class="monitor-settings-unit">%</span></label
      >
      <label
        ><span>网络带宽阈值</span
        ><el-input-number
          controls-position="right"
          v-model="draft.network_threshold"
          :min="1"
          :max="100"
        /><span class="monitor-settings-unit">%</span></label
      >
      <label
        ><span>网络带宽上限</span
        ><el-input-number
          controls-position="right"
          v-model="draft.network_bandwidth_mbps"
          :min="0"
          :max="1000000"
          :precision="2"
        /><span class="monitor-settings-unit">Mbps</span></label
      >
      <label
        ><span>监控网卡</span
        ><el-input
          v-model="draft.network_interface"
          maxlength="15"
          placeholder="自动选择，或填写 eth0"
      /></label>
      <p class="monitor-process-note">
        带宽上限填 0
        时使用网卡链路速率；云服务器可填写服务商限速。指定网卡时仅统计该接口，未知链路速率不会显示为
        0%。
      </p>
      <label
        ><span>持续触发</span
        ><el-input-number
          controls-position="right"
          v-model="draft.trigger_seconds"
          :min="15"
          :max="3600"
          :step="15"
        /><span class="monitor-settings-unit">秒</span></label
      >
      <label
        ><span>持续恢复</span
        ><el-input-number
          controls-position="right"
          v-model="draft.recovery_seconds"
          :min="15"
          :max="3600"
          :step="15"
        /><span class="monitor-settings-unit">秒</span></label
      >
      <p class="monitor-process-note">
        当前范围采集失败 {{ failureCount }} 次；受管服务
        {{
          serviceProblems.length
            ? serviceProblems.length + " 项需核对"
            : services.length
              ? services.length + " 项状态一致"
              : "暂无记录"
        }}。
      </p>
      <el-button class="monitor-services-button" @click="servicesOpen = true"
        >查看受管服务状态</el-button
      >
    </div>
    <template #footer
      ><el-button :disabled="busy" @click="settingsOpen = false">取消</el-button
      ><el-button type="primary" :loading="busy" @click="saveSettings"
        >保存设置</el-button
      ></template
    >
  </el-dialog>
</template>

<style scoped>
.monitor-page {
  position: relative;
  display: grid;
  grid-template-columns: minmax(0, 1.05fr) minmax(0, 1fr) 420px;
  grid-template-rows: auto 228px 198px minmax(173px, auto);
  gap: 11px 10px;
}
.monitor-page > .el-alert,
.monitor-toolbar,
.monitor-summary {
  grid-column: 1 / -1;
}
.monitor-chart-card {
  grid-column: span 1;
}
.cpu-chart-card {
  grid-column: 1;
  grid-row: 2;
}
.memory-chart-card {
  grid-column: 2;
  grid-row: 2;
}
.disk-chart-card {
  grid-column: 1;
  grid-row: 3;
}
.network-chart-card {
  grid-column: 2;
  grid-row: 3;
}
.service-card {
  grid-column: 1 / -1;
  grid-row: 5;
}
.monitor-side {
  grid-column: 3;
  grid-row: 2 / 5;
  display: grid;
  grid-template-rows: 292px minmax(0, 1fr);
  gap: 12px;
  min-width: 0;
}
.monitor-side > .alert-card {
  overflow: auto;
}
.monitor-service-link {
  padding: 0;
  color: inherit;
  font: inherit;
  background: none;
  border: 0;
  cursor: pointer;
  text-decoration: underline;
  text-underline-offset: 3px;
}
.monitor-threshold-card {
  overflow: hidden;
}
.monitor-process-card {
  container: monitor-process / inline-size;
  grid-column: 1 / 3;
  grid-row: 4;
  overflow: hidden;
}
.monitor-threshold-card .chart-heading {
  padding: 10px 16px;
  border-bottom: 1px solid #e9eef5;
}
.monitor-threshold-card .chart-heading h2 {
  margin: 0;
  font-size: 18px;
}
.monitor-text-button {
  border: 0;
  background: transparent;
  color: #617591;
  font-size: 12px;
  cursor: pointer;
}
.monitor-threshold-list {
  padding: 4px 12px;
}
.monitor-threshold-list > div {
  min-height: 32px;
  display: grid;
  grid-template-columns: 1fr 90px 60px;
  align-items: center;
  gap: 8px;
  border-bottom: 1px solid #e9eef5;
  color: #344760;
  font-size: 14px;
}
.monitor-threshold-label {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}
.monitor-threshold-icon {
  flex: none;
  width: 25px;
  height: 25px;
  border-radius: 5px;
  font-size: 18px;
}
.monitor-threshold-icon.green {
  color: #00ae55;
  background: #e7f9ef;
}
.monitor-threshold-icon.blue {
  color: #087bff;
  background: #e8f3ff;
}
.monitor-threshold-icon.purple {
  color: #823de2;
  background: #f2eaff;
}
.monitor-threshold-icon.orange {
  color: #f16a24;
  background: #fff0e7;
}
.monitor-threshold-list > div:last-child {
  border-bottom: 0;
}
.monitor-threshold-list em.unknown {
  color: #64748b;
  background: #f1f4f8;
}
.monitor-threshold-list em.pending {
  color: #b85a0a;
  background: #fff2dd;
}
:global(.monitor-settings-dialog .el-dialog__body) {
  max-height: min(620px, calc(100dvh - 210px));
  overflow-y: auto;
}
:global(.monitor-settings-dialog .el-input) {
  max-width: 200px;
}
:global(html.dark .monitor-threshold-list em.unknown) {
  color: var(--panel-muted);
  background: var(--el-fill-color-light);
}
:global(html.dark .monitor-threshold-list em.pending) {
  color: #ffc76e;
  background: #3b3122;
}
.monitor-threshold-list b {
  font-weight: 400;
}
.monitor-threshold-list em {
  font-style: normal;
  color: #08a856;
  text-align: center;
  border-radius: 5px;
  background: #e8f8ef;
  padding: 3px 4px;
}
.monitor-threshold-list em.alarm {
  color: #d93838;
  background: #ffebeb;
}
.monitor-process-heading {
  min-height: 40px;
  padding: 5px 14px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  border-bottom: 1px solid #e9eef5;
}
.monitor-process-heading h2 {
  margin: 0;
  font-size: 18px;
}
.monitor-process-heading > div {
  display: flex;
  gap: 4px;
}
.monitor-process-heading > div button:not(.monitor-text-button) {
  border: 1px solid #e4eaf2;
  background: #f5f8fc;
  color: #506481;
  padding: 5px 11px;
  font-size: 12px;
  border-radius: 4px;
}
.monitor-process-heading > div button.active {
  background: #08a856;
  color: white;
  border-color: #08a856;
}
.monitor-process-scroll {
  overflow: auto;
  margin: 0 14px;
}
/* Reserve room for native overlay scrollbars only when the table is narrow. */
@container monitor-process (max-width: 720px) {
  .monitor-process-scroll {
    padding-bottom: 16px;
  }
}
.monitor-process-table {
  min-width: 976px;
  width: 100%;
  table-layout: fixed;
  border-collapse: collapse;
  font-size: 12px;
  color: #344760;
}
/* Reference table anchors at a 1006px card: 51/134/95/133/120/155/223/65.
   Keep the same proportions when the card grows; narrow views scroll the
   native table so names or rates never push the other columns off-grid. */
.process-index-column { width: 5.2254%; }
.process-name-column { width: 13.7295%; }
.process-pid-column { width: 9.7336%; }
.process-cpu-column { width: 13.6270%; }
.process-memory-column { width: 12.2951%; }
.process-rate-column { width: 15.8811%; }
.process-state-column { width: 22.8484%; }
.process-action-column { width: 6.6599%; }
.monitor-process-table th {
  background: #f7faff;
  height: 23px;
  text-align: left;
  font-weight: 550;
  font-size: 11px;
}
.monitor-process-table td {
  height: 21px;
  border-top: 1px solid #e9eef5;
}
.monitor-process-table th,
.monitor-process-table td {
  padding: 0 10px;
  white-space: nowrap;
}
.monitor-process-table button {
  color: #0aa359;
  border: 0;
  background: transparent;
  cursor: pointer;
}
.monitor-process-table .monitor-process-name {
  display: block;
  max-width: 100%;
  padding: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: inherit;
  font: inherit;
  text-align: left;
}
.monitor-process-rate {
  overflow: hidden;
  text-overflow: ellipsis;
}
.monitor-process-state {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  color: var(--panel-muted, #64799a);
}
.monitor-process-state.running { color: var(--panel-primary, #08ad5b); }
.monitor-process-state.waiting { color: #bb710a; }
.monitor-process-state.zombie { color: #d93838; }
:global(html.dark .monitor-process-state.waiting) { color: #ffc76e; }
:global(html.dark .monitor-process-state.zombie) { color: #ff9292; }
.monitor-process-state i {
  flex: none;
  width: 9px;
  height: 9px;
  background: currentColor;
  mask: url("./assets/bootstrap-icons/circle-fill.svg") center / contain no-repeat;
}
.monitor-process-table .monitor-process-empty {
  text-align: center;
  color: #8191a5;
  height: 65px;
}
.monitor-process-detail {
  display: grid;
  grid-template-columns: 105px minmax(0, 1fr);
  margin: 12px 0 0;
  border: 1px solid #e7edf4;
  border-radius: 6px;
  overflow: hidden;
}
.monitor-process-detail dt,
.monitor-process-detail dd {
  display: flex;
  align-items: center;
  min-height: 37px;
  margin: 0;
  padding: 6px 11px;
  border-bottom: 1px solid #e9eef4;
  font-size: 12px;
}
.monitor-process-detail dt {
  color: #71829a;
  background: #f8fbfe;
}
.monitor-process-detail dd {
  color: #263b56;
  overflow-wrap: anywhere;
}
.monitor-process-detail dt:nth-last-child(2),
.monitor-process-detail dd:last-child {
  border-bottom: 0;
}
.monitor-process-note {
  margin: 8px 0 0;
  color: #71829a;
  font-size: 12px;
  line-height: 1.5;
}
.monitor-cpu-bar {
  display: inline-block;
  vertical-align: middle;
  width: 55px;
  height: 8px;
  border-radius: 4px;
  background: #e8eef5;
  overflow: hidden;
  margin-right: 6px;
}
.monitor-cpu-bar i {
  display: block;
  height: 100%;
  background: #0aa65a;
  border-radius: 4px;
}
.monitor-toolbar,
.chart-heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 20px;
  padding: 20px 22px;
}
.monitor-toolbar {
  position: absolute;
  inset: 0 0 auto;
  z-index: 3;
  min-height: 0;
  height: 0;
  padding: 0;
  border: 0;
  box-shadow: none;
  background: transparent;
  overflow: visible;
}
.monitor-toolbar > div:first-child {
  display: none;
}
.monitor-toolbar .monitor-actions {
  position: absolute;
  z-index: 3;
  right: 0;
  top: -55px;
}
.monitor-toolbar h2,
.chart-heading h2 {
  margin: 0 0 5px;
  font-size: 17px;
}
.monitor-toolbar p,
.chart-heading p {
  margin: 0;
  color: #77837d;
  font-size: 13px;
}
.monitor-actions {
  display: flex;
  align-items: center;
  gap: 10px;
}
.monitor-range-tabs {
  display: inline-flex;
  border: 1px solid #dce5f1;
  border-radius: 5px;
  overflow: hidden;
  background: white;
}
.monitor-range-tabs button {
  min-width: 76px;
  height: 35px;
  padding: 0 13px;
  border: 0;
  border-right: 1px solid #dce5f1;
  color: #344760;
  background: white;
  cursor: pointer;
  font: inherit;
}
.monitor-range-tabs button:last-child {
  border-right: 0;
}
.monitor-range-tabs button.active {
  color: #009e54;
  box-shadow: inset 0 0 0 1px #00aa59;
  border-radius: 4px;
  font-weight: 600;
}
.monitor-more-range {
  border: 0;
  background: transparent;
  color: #53647c;
  cursor: pointer;
  font: inherit;
  white-space: nowrap;
}
.monitor-range-tabs .monitor-more-range {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 4px;
  min-width: 26px;
  padding: 0 6px;
}
.monitor-refresh-controls {
  display: inline-flex;
  align-items: center;
  gap: 2px;
}
.monitor-refresh-now {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 35px;
  padding: 0;
  color: var(--panel-muted, #64799a);
  background: transparent;
  border: 0;
  cursor: pointer;
}
.monitor-refresh-now:disabled {
  cursor: wait;
}
.monitor-auto-refresh {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
  height: 35px;
  padding: 0 4px;
  background: transparent;
  border: 0;
  color: inherit;
  font: inherit;
  cursor: pointer;
}
.monitor-auto-refresh .el-icon {
  font-size: 13px;
}
.monitor-summary {
  display: grid;
  grid-template-columns: repeat(5, 1fr);
  gap: 12px;
}
.monitor-summary article {
  position: relative;
  min-height: 146px;
  padding: 15px 16px 46px;
  display: flex;
  align-items: flex-start;
  gap: 24px;
}
.monitor-sparkline {
  position: absolute;
  bottom: 8px;
  left: 15px;
  width: calc(100% - 30px);
  height: 30px;
}
.monitor-summary article > div {
  display: grid;
  gap: 6px;
  min-width: 0;
}
.monitor-cpu-description {
  display: flex;
  flex-wrap: wrap;
  column-gap: 4px;
}
.monitor-cpu-frequency {
  white-space: nowrap;
  overflow-wrap: normal;
}
.monitor-summary-icon {
  width: 60px;
  height: 60px;
  border-radius: 10px;
  display: grid;
  place-items: center;
  flex: none;
  font-size: 30px;
}
.monitor-summary .monitor-summary-icon :deep(.el-icon) {
  font-size: 32px;
}
.monitor-stat-symbol {
  width: 34px;
  height: 34px;
  display: block;
  background: currentColor;
}
.monitor-stat-symbol.cpu {
  mask: url("./assets/bootstrap-icons/cpu-fill.svg") center / contain no-repeat;
}
.monitor-stat-symbol.database {
  mask: url("./assets/bootstrap-icons/database.svg") center / contain no-repeat;
}
.monitor-reference-tile { overflow: hidden; border-radius: 27%; }
.monitor-reference-tile > img { display: block; width: 100%; height: 100%; object-fit: contain; }
.monitor-summary-icon.green {
  background: #e4f8ed;
  color: #08ad5b;
}
.monitor-summary-icon.blue {
  background: #e7f2ff;
  color: #2387eb;
}
.monitor-summary-icon.purple {
  background: #f0e9ff;
  color: #8747e8;
}
.monitor-summary-icon.orange {
  background: #fff0e7;
  color: #f27621;
}
.monitor-summary small,
.monitor-summary article > div > span {
  color: #7b8982;
  font-size: 14px;
}
.monitor-summary strong {
  font-size: 28px;
  color: #10213a;
  line-height: 1;
}
.monitor-summary .danger {
  color: #c24b48;
}
:global(html.dark .monitor-summary strong:not(.danger)),
:global(html.dark .monitor-process-table),
:global(html.dark .monitor-process-detail dd) {
  color: var(--panel-text);
}
:global(html.dark .monitor-summary small),
:global(html.dark .monitor-summary article > div > span),
:global(html.dark .monitor-threshold-list > div),
:global(html.dark .monitor-text-button),
:global(html.dark .monitor-process-note),
:global(html.dark .monitor-process-detail dt) {
  color: var(--panel-muted);
}
:global(html.dark .monitor-summary .danger) {
  color: #ff9292;
}
:global(html.dark .monitor-threshold-card .chart-heading),
:global(html.dark .monitor-threshold-list > div),
:global(html.dark .monitor-process-heading),
:global(html.dark .monitor-process-table td),
:global(html.dark .monitor-process-detail),
:global(html.dark .monitor-process-detail dt),
:global(html.dark .monitor-process-detail dd) {
  border-color: var(--panel-border);
}
:global(html.dark .monitor-process-table th) {
  color: var(--panel-text);
  background: var(--el-table-header-bg-color);
}
:global(
  html.dark
    .monitor-process-heading
    > div
    button:not(.active):not(.monitor-text-button)
),
:global(html.dark .monitor-process-detail dt) {
  color: var(--panel-muted);
  background: var(--el-fill-color-light);
  border-color: var(--panel-border);
}
:global(html.dark .monitor-process-table button) {
  color: var(--el-color-primary);
}
:global(html.dark .monitor-cpu-bar) {
  background: var(--el-border-color);
}
:global(html.dark .monitor-threshold-list em) {
  color: var(--el-color-primary);
  background: var(--el-color-primary-light-9);
}
:global(html.dark .monitor-threshold-list em.alarm) {
  color: #ff9292;
  background: #422b33;
}
:global(html.dark .monitor-range-tabs),
:global(html.dark .monitor-range-tabs button) {
  color: var(--panel-muted);
  background: var(--el-fill-color-light);
  border-color: var(--panel-border);
}
:global(html.dark .monitor-range-tabs button.active) {
  color: var(--el-color-primary);
  background: var(--el-color-primary-light-9);
  box-shadow: inset 0 0 0 1px var(--el-color-primary);
}
:global(html.dark .monitor-more-range),
:global(html.dark .monitor-auto-refresh) {
  color: var(--panel-muted);
}
.monitor-chart-card {
  height: 100%;
  padding-bottom: 10px;
  overflow: hidden;
  position: relative;
}
.monitor-chart-card .chart-heading,
.service-card .chart-heading,
.alert-card .chart-heading {
  padding: 13px 16px 9px;
}
.monitor-chart-card .chart-heading h2,
.service-card .chart-heading h2,
.alert-card .chart-heading h2 {
  font-size: 14px;
}
.monitor-chart-card .chart-heading p,
.service-card .chart-heading p,
.alert-card .chart-heading p {
  font-size: 10px;
}
.monitor-chart-card svg {
  display: block;
  width: calc(100% - 32px);
  height: 126px;
  margin: 0 16px;
}
.disk-chart-card svg,
.network-chart-card svg {
  height: 108px;
}
.line {
  fill: none;
  stroke-width: 2.5;
  vector-effect: non-scaling-stroke;
}
.cpu-line {
  stroke: #08a856;
}
.memory-line {
  stroke: #08a856;
}
.disk-line {
  stroke: #d7954e;
}
.disk-read-line {
  stroke: #08a856;
}
.disk-write-line {
  stroke: #1975e8;
}
.rx-line {
  stroke: #08a856;
}
.tx-line {
  stroke: #1975e8;
}
.legend {
  display: flex;
  gap: 15px;
  font-size: 12px;
  color: #637069;
}
.legend span:before {
  content: "";
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  margin-right: 6px;
}
.legend .cpu:before {
  background: #08a856;
}
.legend .memory:before {
  background: #08a856;
}
.legend .disk:before {
  background: #d7954e;
}
.legend .disk-read:before {
  background: #08a856;
}
.legend .disk-write:before {
  background: #1975e8;
}
.legend .rx:before {
  background: #08a856;
}
.legend .tx:before {
  background: #1975e8;
}
.chart-axis {
  display: flex;
  flex-direction: row;
  justify-content: space-between;
  width: auto;
  margin: 0 16px;
  padding: 0;
  color: #8a9690;
  font-family: inherit;
  font-size: 10px;
}
.chart-axis span {
  white-space: nowrap;
}
.monitor-chart-tooltip {
  position: absolute;
  z-index: 2;
  top: 68px;
  display: grid;
  gap: 3px;
  padding: 8px 10px;
  border: 1px solid #dfe7ef;
  border-radius: 5px;
  background: #fff;
  box-shadow: 0 4px 14px #17253b20;
  color: #30435f;
  font-size: 10px;
  pointer-events: none;
}
.monitor-chart-tooltip b {
  font-size: 10px;
}
.chart-empty {
  padding: 38px 22px;
  text-align: center;
  color: #7b8982;
}
.alert-card {
  height: 100%;
  overflow: auto;
  padding-bottom: 12px;
}
.service-card {
  min-height: 180px;
  height: auto;
  overflow: auto;
  padding-bottom: 12px;
}
.service-group {
  border-top: 1px solid #edf0ef;
}
.service-group summary {
  display: flex;
  justify-content: space-between;
  padding: 14px 22px;
  cursor: pointer;
  color: #394b43;
}
.service-group summary span {
  color: #849089;
  font-size: 12px;
}
.service-row {
  display: grid;
  grid-template-columns: 1fr 120px 100px;
  align-items: center;
  gap: 14px;
  margin: 0 22px;
  padding: 11px 0;
  border-top: 1px dashed #edf0ef;
}
.service-row > div {
  display: grid;
  gap: 3px;
}
.service-row small,
.service-row > span {
  color: #7b8982;
  font-size: 12px;
}
/* Five compact records keep the same rhythm as the reference card. */
.alert-card {
  padding: 0 16px 12px;
}
.alert-card .chart-heading {
  padding: 8px 0 10px;
  min-height: 41px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  border-bottom: 1px solid #e9eef5;
}
.alert-card .chart-heading h2 {
  margin: 0;
  font-size: 18px;
  line-height: 22px;
}
.alert-card .monitor-text-button {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  white-space: nowrap;
}
.monitor-alert-count {
  min-width: 18px;
  padding: 1px 4px;
  border-radius: 4px;
  background: #fff0f0;
  color: #c73535;
  font-size: 11px;
  line-height: 16px;
  text-align: center;
}
:global(html.dark .monitor-alert-count) {
  background: #442831;
  color: #ffaaaa;
}
.monitor-alert-preview {
  display: grid;
  grid-template-columns: 34px minmax(0, 1fr) auto;
  align-items: center;
  gap: 10px;
  width: 100%;
  min-height: 50px;
  padding: 6px 0;
  text-align: left;
  border-bottom: 1px solid #e9eef5;
}
.monitor-alert-preview:last-child {
  border-bottom: 0;
}
.monitor-alert-preview:hover {
  background: #f7faff;
}
.monitor-alert-preview:focus-visible {
  outline-offset: -2px;
}
.monitor-alert-icon {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border-radius: 8px;
  background: #fff0f0;
  color: #ff3b3b;
  font-size: 22px;
}
.monitor-alert-preview.resolved .monitor-alert-icon {
  color: #00ae55;
  background: #e7f9ef;
}
.monitor-alert-copy {
  display: grid;
  gap: 3px;
  min-width: 0;
}
.monitor-alert-copy strong {
  font-size: 14px;
  line-height: 18px;
  font-weight: 500;
  color: #263b56;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.monitor-alert-copy small,
.monitor-alert-preview time {
  font-size: 13px;
  line-height: 16px;
  color: #71829a;
}
.monitor-alert-copy small {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.monitor-alert-preview time {
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}
.monitor-alert-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
}
.monitor-alert-rule {
  margin: 12px 0;
  color: #617591;
  font-size: 12px;
  line-height: 1.65;
}
.monitor-alert-history-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 12px 0;
  border-top: 1px solid var(--el-border-color);
}
.monitor-alert-history-copy {
  display: grid;
  gap: 5px;
  min-width: 0;
  text-align: left;
}
.monitor-alert-history-copy strong {
  font-size: 14px;
  font-weight: 500;
  overflow-wrap: anywhere;
}
.monitor-alert-history-copy small,
.monitor-alert-history-copy time {
  color: #71829a;
  font-size: 12px;
  overflow-wrap: anywhere;
}
.monitor-alert-detail-title {
  font-size: 16px;
  line-height: 1.5;
  margin: 0 0 10px;
}
.monitor-alert-event-title {
  margin: 14px 0 8px;
  font-size: 13px;
}
.monitor-alert-event-list {
  margin: 0;
  padding: 0;
  list-style: none;
}
.monitor-alert-event-list li {
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 6px;
  font-size: 12px;
  padding: 8px 0;
  border-top: 1px solid var(--el-border-color);
}
.monitor-alert-event-list time {
  color: #71829a;
}
:global(.monitor-alert-dialog .el-dialog__body) {
  max-height: calc(88dvh - 140px);
  overflow-y: auto;
}
:global(html.dark .monitor-alert-preview) {
  border-color: var(--el-border-color);
}
:global(html.dark .monitor-alert-preview:hover) {
  background: var(--el-fill-color-light);
}
:global(html.dark .monitor-alert-copy strong) {
  color: var(--panel-text);
}
:global(html.dark .monitor-alert-icon) {
  background: #442831;
  color: #ff8585;
}
:global(html.dark .monitor-alert-preview.resolved .monitor-alert-icon) {
  background: #183a2c;
  color: #65df9a;
}
:global(html.dark .monitor-alert-copy small),
:global(html.dark .monitor-alert-preview time),
:global(html.dark .monitor-alert-history-copy small),
:global(html.dark .monitor-alert-history-copy time),
:global(html.dark .monitor-alert-event-list time),
:global(html.dark .monitor-alert-rule) {
  color: var(--panel-muted);
}
@media (max-width: 760px) {
  .monitor-alert-preview {
    grid-template-columns: 34px minmax(0, 1fr);
    gap: 4px 10px;
    padding: 8px 0;
  }
  .monitor-alert-preview time {
    grid-column: 2;
  }
  .monitor-alert-icon {
    grid-row: 1 / 3;
  }
  .alert-card {
    padding: 0 12px 12px;
  }
}
.monitor-settings {
  display: grid;
  gap: 15px;
}
.monitor-settings label {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 180px 38px;
  align-items: center;
  gap: 8px;
  color: #4b5d54;
}
.monitor-settings label > .el-input-number,
.monitor-settings label > .el-input {
  width: 100%;
}
.monitor-settings-unit {
  font-size: 12px;
  white-space: nowrap;
}
:global(html.dark .monitor-settings label) {
  color: var(--panel-text);
}
.monitor-settings .el-alert {
  margin-bottom: 4px;
}
@media (max-width: 760px) {
  .monitor-page {
    grid-template-columns: 1fr;
    grid-template-rows: none;
    grid-auto-rows: auto;
  }
  .monitor-chart-card {
    min-height: 230px;
  }
  .monitor-side {
    grid-column: 1;
    grid-row: auto;
    grid-template-rows: auto auto;
  }
  .monitor-page > *,
  .monitor-toolbar,
  .monitor-summary,
  .monitor-chart-card,
  .monitor-threshold-card,
  .monitor-process-card,
  .service-card,
  .alert-card {
    grid-column: 1;
    grid-row: auto;
  }
  .monitor-toolbar,
  .chart-heading {
    align-items: flex-start;
    flex-direction: column;
  }
  .monitor-toolbar {
    position: static;
    display: flex;
    height: auto;
    padding: 10px;
    border: 1px solid #e4eaf2;
    background: white;
  }
  .monitor-toolbar .monitor-actions {
    position: static;
    flex-wrap: wrap;
  }
  .monitor-actions {
    width: 100%;
  }
  .monitor-range-tabs {
    max-width: 100%;
  }
  .monitor-range-tabs button {
    min-width: 0;
  }
  .monitor-summary {
    grid-template-columns: repeat(2, 1fr);
  }
  .monitor-summary article {
    min-height: 122px;
    padding: 12px 12px 46px;
    gap: 8px;
  }
  .monitor-summary-icon {
    width: 36px;
    height: 36px;
    font-size: 23px;
    border-radius: 8px;
  }
  .monitor-summary .monitor-summary-icon :deep(.el-icon) {
    font-size: 23px;
  }
  .monitor-stat-symbol {
    width: 24px;
    height: 24px;
  }
  .monitor-summary article > div {
    min-width: 0;
    gap: 5px;
  }
  .monitor-summary strong {
    font-size: 22px;
  }
  .monitor-summary small,
  .monitor-summary article > div > span {
    font-size: 11px;
    overflow-wrap: anywhere;
  }
  .monitor-process-heading {
    flex-wrap: wrap;
    align-items: flex-start;
    gap: 6px;
  }
  .monitor-process-heading > div {
    flex-wrap: wrap;
  }
  .monitor-chart-card svg {
    height: 190px;
    width: calc(100% - 28px);
    margin: 0 14px;
  }
  .legend {
    flex-wrap: wrap;
  }
  .service-row {
    grid-template-columns: 1fr auto;
    margin: 0 14px;
  }
  .service-row > span {
    display: none;
  }
  .monitor-settings label {
    grid-template-columns: minmax(0, 1fr) 130px 30px;
    gap: 6px;
  }
  .monitor-settings label > .el-input-number {
    grid-column: 2;
  }
}
@media (min-width: 761px) and (max-width: 1200px) {
  .monitor-page {
    grid-template-columns: 1fr 1fr;
  }
  .monitor-page > .el-alert,
  .monitor-toolbar,
  .monitor-summary {
    grid-column: 1 / -1;
  }
  .service-card,
  .monitor-side,
  .monitor-process-card {
    grid-column: 1 / -1;
    grid-row: auto;
  }
  .monitor-side {
    grid-template-columns: 1fr 1fr;
    grid-template-rows: minmax(292px, auto);
  }
  .monitor-summary {
    grid-template-columns: repeat(3, 1fr);
  }
}
</style>
