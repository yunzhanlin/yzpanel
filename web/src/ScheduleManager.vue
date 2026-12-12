<script setup lang="ts">
import {airy} from './appearance'

import { Calendar, VideoPlay } from "@element-plus/icons-vue";

import { scheduleText, scheduleCron, schedulePayload, weekdayLabels as weekdays, type ScheduleCadence } from "./scheduleCadence";
import { scheduleNextRunHint, validScheduleTimestamp } from "./scheduleTiming";
import { checkedScheduleLatest, checkedScheduleRunPage, checkedRecentScheduleRuns, type ScheduleRunRecord as Run } from "./scheduleHistory";
interface LogInspection {
    request_id: string;
    site_id: string;
    state: string;
    retention_days: number;
    started_at: string;
    plan_sha256?: string;
    read_only: boolean;
    result?: {
        rotated: number;
        deleted: number;
        deleted_bytes: number;
    };
    continuation?: {
        verified_at: string;
        evidence_sha256: string;
    };
    files: {
        name: string;
        role: string;
        state: string;
        archive_state?: string;
        planned_bytes: number;
    }[];
}

const logInspection = ref<LogInspection | null>(null);

const logInspectionOpen = ref(false), logInspectionBusy = ref(false), logInspectionError = ref("");

const logContinuationAcknowledged = ref(false), logContinuationBusy = ref(false), logInspectedRunState = ref("");

let logInspectionRequest = 0;

const logFileState: Record<string, string> = {
    absent: "当前不存在（不能据此单独推断删除原因）",
    unverifiable: "类型、归属或权限不可核实",
    different_inode: "当前为不同 inode，文件保留",
    original_inode_written: "原 inode 存在，随后有写入",
    original_inode_unchanged: "原 inode 与记录一致",
    original_inode_owner_changed: "原 inode 仍在，日志账户归属已变化",
};

const logOperationState: Record<string, string> = { not_recorded: "无持久记录", running: "已开始，未确认完成", unknown: "结果未知，已停止自动重复执行", completed: "已保存完成结果" };

import { formatPanelDateTime, panelTimeZone } from "./panelTime";
import { calendarDateOffset, checkedScheduleStatistics, scheduleStatisticsPath, statisticsCalendarDate, type ScheduleStatistics, type ScheduleStatisticsQuery, type StatisticsPeriod } from "./scheduleStatistics";
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import PanelIcon from "./PanelIcon.vue";
import ScheduleRunRequests from "./ScheduleRunRequests.vue";
import ScheduleRetention from "./ScheduleRetention.vue";
import { ElMessage, ElMessageBox } from "element-plus";
import {
  Clock,
  WarningFilled,
  CircleCheckFilled,
  CircleCloseFilled,
  Refresh,
  Search,
  ArrowDown,
} from "@element-plus/icons-vue";

interface Schedule extends ScheduleCadence {
  id: string;
  name: string;
  kind: "database_backup" | "site_backup" | "log_cleanup" | "admin_script";
  target_id: string;
  target_name: string;
  database_engine?: "mysql" | "mariadb";
  instance_id?: string;
  instance_name?: string;
  release_id?: string;
  timezone: string;
  retention_count: number;
  script?: string;
  script_site_id?: string;
  timeout_seconds?: number;
  remote_id?: string;
  remote_name?: string;
  enabled: boolean;
  revision: number;
  next_run_at: number;
  last_run_at?: number;
  created_at: string;
  updated_at: string;

schedule_type: "hourly" | "daily" | "weekly" | "monthly";
minute: number;
hour: number;
weekday: number;
}
interface Database {
  id: string;
  server_id: string;
  name: string;
  status: string;
}
interface DatabaseData {
  databases: Database[];
  servers: { id: string; name: string; status: string }[];
  actual: {
    servers: { id: string; service_state: string; authenticated?: boolean }[];
  };
}
interface MariaDBDatabase { id: string; instance_id: string; name: string; recovery_state?: string; }
interface MariaDBInstance { id: string; name: string; release_id: string; status: string; }
interface Site {
  php_version_id?: string;
  id: string;
  name: string;
  domain: string;
  status: string;
}
interface BackupRemote {
  id: string;
  name: string;
  enabled: boolean;
}
defineEmits<{viewjob:[id:string]}>();
const props = defineProps<{
  actor: string;
  csrf: string;
  api: <T>(path: string, method?: string, body?: unknown, key?: string) => Promise<T>;
}>();
const schedules = ref<Schedule[]>([]),
  runs = ref<Run[]>([]),
  historyPage = ref(1),
  databases = ref<DatabaseData>({
    databases: [],
    servers: [],
    actual: { servers: [] },
  }),
  sites = ref<Site[]>([]),
  mariadbDatabases = ref<MariaDBDatabase[]>([]),
  mariadbInstances = ref<MariaDBInstance[]>([]),
  remotes = ref<BackupRemote[]>([]),
  loading = ref(false),
  loaded = ref(false),
  saving = ref(false),
  error = ref(""),
  dialogOpen = ref(false),
  editing = ref(false),
  kindFilter = ref("all"),
  statusFilter = ref("all"),
  searchText = ref(""),
  selectedScheduleIDs = ref<string[]>([]),
  batchBusy = ref(false),
  scheduleLogsOpen = ref(false),
  scheduleLogsTarget = ref<{id:string;name:string} | null>(null),
  scheduleTable = ref<{ clearSelection: () => void } | null>(null),
  statisticsPeriod = ref<StatisticsPeriod>("7"),
  runPickerOpen = ref(false),
  taskSettingsOpen = ref(false);
const statisticsDays = ref(7);

const runRequests = ref<InstanceType<typeof ScheduleRunRequests> | null>(null);
const canRunNow = computed(() => loaded.value && !!runRequests.value?.canBegin);
let sessionEpoch = 0, disposed = false;
const savedTaskSettings = (() => {
  try {
    const value = JSON.parse(localStorage.getItem("panel-schedule-defaults") || "{}");
    return {
      timezone: typeof value.timezone === "string" && value.timezone.length <= 64 ? value.timezone : Intl.DateTimeFormat().resolvedOptions().timeZone || "Asia/Shanghai",
      hour: Number.isInteger(value.hour) && value.hour >= 0 && value.hour <= 23 ? value.hour : 3,
      retention_count: Number.isInteger(value.retention_count) && value.retention_count >= 1 && value.retention_count <= 100 ? value.retention_count : 7,
    };
  } catch {
    return { timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "Asia/Shanghai", hour: 3, retention_count: 7 };
  }
})();
const taskSettings = ref(savedTaskSettings);
const historyPageSize = 5;
const historyPages = computed(() => Math.max(1, Math.ceil(runs.value.length / historyPageSize)));
const visibleRuns = computed(() => runs.value.slice((historyPage.value - 1) * historyPageSize, historyPage.value * historyPageSize));
const filteredSchedules = computed(() => schedules.value.filter((item) =>
  (kindFilter.value === "all" || item.kind === kindFilter.value) &&
  (statusFilter.value === "all" || (statusFilter.value === "enabled") === item.enabled) &&
  (!searchText.value.trim() || `${item.name} ${item.target_name} ${item.remote_name || ""}`.toLocaleLowerCase().includes(searchText.value.trim().toLocaleLowerCase())),
));
const selectedSchedules = computed(() => schedules.value.filter(item => selectedScheduleIDs.value.includes(item.id)));
const latestRuns = ref<Record<string, Run | null>>({});
const scheduleLogs = ref<Run[]>([]), scheduleLogsLoading = ref(false), scheduleLogsError = ref("");
const scheduleLogsCursors = ref<string[]>([""]), scheduleLogsNext = ref("");
let scheduleLogsSerial = 0;
const lastRun = (item: Schedule) => latestRuns.value[item.id] || undefined;
const readyPHPSites = computed(() => readySites.value.filter(site => site.php_version_id));
const scriptSite = computed(() => readyPHPSites.value.find(site => site.id === draft.value.script_site_id));
const scheduleKindLabel = (item: Schedule) => item.kind === "site_backup" ? "网站备份" : item.kind === "log_cleanup" ? "系统维护" : item.kind === "admin_script" ? (item.script_site_id ? "PHP 脚本" : "Shell 脚本") : item.database_engine === "mariadb" ? "MariaDB 备份" : "数据库备份";
const statisticsRuns = computed(() => runs.value.filter((item) => item.scheduled_for >= Math.floor(Date.now() / 1000) - statisticsDays.value * 86400));

function scheduleTargetSummary(row: Schedule) {
  const type = row.kind === "site_backup" ? "网站文件自动备份"
    : row.kind === "log_cleanup" ? "网站日志清理"
    : row.kind === "admin_script" ? (row.script_site_id ? "网站 PHP 脚本" : "Shell 脚本")
    : row.database_engine === "mariadb" ? "MariaDB 自动备份" : "MySQL 自动备份";
  const retention = row.kind === "admin_script" ? "无备份保留"
    : `${row.retention_count} ${row.kind === "log_cleanup" ? "天" : "份"}`;
  return [type, row.target_name || "受限任务", retention,
    ...(row.remote_name ? [`远端：${row.remote_name}`] : [])].join(" · ");
}
const statistics = ref<ScheduleStatistics | null>(null);
const statisticsSelection = ref<StatisticsPeriod>("7");
const statisticsLoading = ref(false), statisticsError = ref(""), statisticsRangeOpen = ref(false);
const statisticsRange = ref<[string, string] | null>(null), statisticsDraftFrom = ref(""), statisticsDraftTo = ref("");
const statisticsLoadedKey = ref("");
let statisticsSerial = 0, statisticsLoadedAt = 0, statisticsPendingKey = "", statisticsDisposed = false;
const currentStatisticsQuery = (): ScheduleStatisticsQuery => ({ period: statisticsPeriod.value, timezone: panelTimeZone.value, ...(statisticsPeriod.value === "custom" ? { from: statisticsRange.value?.[0], to: statisticsRange.value?.[1] } : {}) });
const statisticsReady = computed(() => statistics.value !== null && !statisticsError.value && statisticsSelection.value === statisticsPeriod.value && statisticsLoadedKey.value === scheduleStatisticsPath(currentStatisticsQuery()));
const statisticCount = (state: "succeeded" | "failed" | "skipped") => statistics.value?.[state] ?? 0;
const statisticPercentage = (state: "succeeded" | "failed" | "skipped") => statistics.value?.total ? statisticCount(state) / statistics.value.total * 100 : 0;
const statisticsParts = computed(() => {
  if (!statisticsReady.value || !statistics.value?.total) return [];
  return [
    { state: "succeeded", color: "#08ad5b", rotation: 0, percentage: statisticPercentage("succeeded") },
    { state: "failed", color: "#f04444", rotation: statisticPercentage("succeeded") * 3.6, percentage: statisticPercentage("failed") },
    { state: "skipped", color: "#99a6b6", rotation: (statisticPercentage("succeeded") + statisticPercentage("failed")) * 3.6, percentage: statisticPercentage("skipped") },
  ].filter(part => part.percentage > 0);
});
function cancelStatisticsRead() { statisticsSerial++; statisticsLoading.value = false; statisticsPendingKey = ""; }
async function refreshStatistics(force = false, query = currentStatisticsQuery()): Promise<boolean> {
  if (statisticsDisposed) return false;
  const key = scheduleStatisticsPath(query);
  if (statisticsLoading.value && !force) return false;
  if (statisticsPendingKey === key) return false;
  if (!force && statisticsLoadedKey.value === key && !statisticsError.value && Date.now() - statisticsLoadedAt < 15000) return true;
  const serial = ++statisticsSerial;
  statisticsPendingKey = key; statisticsLoading.value = true;
  try {
    const result = checkedScheduleStatistics(await props.api<ScheduleStatistics>(key), query);
    if (serial !== statisticsSerial || statisticsDisposed) return false;
    statistics.value = result; statisticsPeriod.value = query.period; statisticsSelection.value = query.period;
    if (query.period === "custom") statisticsRange.value = [query.from!, query.to!];
    statisticsLoadedKey.value = key; statisticsLoadedAt = Date.now(); statisticsError.value = "";
    return true;
  } catch (e) {
    if (serial !== statisticsSerial || statisticsDisposed) return false;
    const message = (e as Error).message;
    if (key === scheduleStatisticsPath(currentStatisticsQuery())) statisticsError.value = message;
    else ElMessage.error(message);
    statisticsSelection.value = statisticsPeriod.value;
    return false;
  } finally {
    if (serial === statisticsSerial && !statisticsDisposed) { statisticsLoading.value = false; statisticsPendingKey = ""; }
  }
}
function selectStatisticsPeriod(period: unknown) {
  if (period !== "7" && period !== "30" && period !== "custom") return;
  if (period !== "custom") { void refreshStatistics(true, { period, timezone: panelTimeZone.value }); return; }
  openStatisticsRange();
}
function openStatisticsRange() {
  cancelStatisticsRead();
  const today = statisticsCalendarDate(Date.now(), panelTimeZone.value);
  statisticsDraftFrom.value = statisticsRange.value?.[0] || calendarDateOffset(today, -6);
  statisticsDraftTo.value = statisticsRange.value?.[1] || today;
  statisticsRangeOpen.value = true;
}
function closeStatisticsRange() { cancelStatisticsRead(); statisticsSelection.value = statisticsPeriod.value; }
async function applyStatisticsRange() {
  if (!statisticsDraftFrom.value || !statisticsDraftTo.value) return;
  if (await refreshStatistics(true, { period: "custom", timezone: panelTimeZone.value, from: statisticsDraftFrom.value, to: statisticsDraftTo.value })) statisticsRangeOpen.value = false;
}
function statisticsDisabledDate(date: Date) {
  const calendar = `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;
  return calendar < "1970-01-01" || calendar > statisticsCalendarDate(Date.now(), panelTimeZone.value);
}
watch(panelTimeZone, () => { cancelStatisticsRead(); void refreshStatistics(true); });
const freshDraft = (): Schedule => ({
  id: "",
  name: "",
  kind: "database_backup",
  database_engine: "mysql",
  target_id: "",
  target_name: "",
  schedule_type: "daily",
  timezone: taskSettings.value.timezone,
  minute: 0,
  hour: taskSettings.value.hour,
  weekday: 1,
  day_of_month: 1,
  retention_count: taskSettings.value.retention_count,
  script_site_id: "",
  script: '#!/bin/bash\nset -euo pipefail\n\necho "计划任务运行正常"\n',
  timeout_seconds: 30,
  remote_id: "",
  remote_name: "",
  enabled: true,
  revision: 0,
  next_run_at: 0,
  created_at: "",
  updated_at: "",
});
const draft = ref<Schedule>(freshDraft());
const previewTime=ref("")
watch(()=> {
 const {schedule_type,timezone,hour,minute,weekday,day_of_month}=draft.value
 return airy.value&&dialogOpen.value&&draft.value.enabled?{schedule_type,timezone,hour,minute,weekday,day_of_month:schedule_type==='monthly'?day_of_month:0}:null
},(payload,_,cleanup)=>{
 previewTime.value=''
 if(!payload)return
 let current=true
 const timer=window.setTimeout(async()=>{
  try{
   if(Object.values(payload).some(v=>v===undefined||v===null))throw Error()
   const {next}=await props.api<{next:number}>('/schedules/preview','POST',payload)
   if(current)previewTime.value=new Intl.DateTimeFormat('zh-CN',{timeZone:payload.timezone,dateStyle:'medium',timeStyle:'short',hourCycle:'h23'}).format(next*1000)
  }catch{if(current)previewTime.value='无法计算，请检查周期与时区'}
 },200)
 cleanup(()=>{current=false;window.clearTimeout(timer)})
})
const logParametersLocked = computed(() => editing.value &&
    runs.value.some((run) => run.schedule_id === draft.value.id && (run.state === "queued" || run.state === "running")) &&
    (draft.value.kind === "log_cleanup" || schedules.value.find((item) => item.id === draft.value.id)?.kind === "log_cleanup"));

const readyDatabases = computed(() =>
  databases.value.databases.filter((db) => {
    const actual = databases.value.actual.servers.find(
      (v) => v.id === db.server_id,
    );
    return (
      db.status === "ready" &&
      actual?.service_state === "active" &&
      actual.authenticated
    );
  }),
);
const readySites = computed(() =>
  sites.value.filter(
    (site) => !["provisioning", "needs_attention"].includes(site.status),
  ),
);
const readyMariaDBDatabases = computed(() =>
  mariadbDatabases.value.filter((database) =>
    (!database.recovery_state || ["completed", "rolled_back"].includes(database.recovery_state)) && mariadbInstances.value.some((instance) => instance.id === database.instance_id && instance.status === "running"),
  ),
);
const mariaDBLabel = (database: MariaDBDatabase) => {
  const instance = mariadbInstances.value.find((value) => value.id === database.instance_id);
  return `${instance?.name || "MariaDB"} / ${database.name} / ${(instance?.release_id || "mariadb").replace("mariadb-", "MariaDB ")}`;
};
const serverName = (id: string) =>
  databases.value.servers.find((v) => v.id === id)?.name || "MySQL";
const stateName: Record<string, string> = {
  queued: "排队中",
  running: "执行中",
  succeeded: "成功",
  failed: "失败",
  skipped: "已跳过",
};
const stateType = (state: string): "success" | "warning" | "danger" | "info" =>
  state === "succeeded"
    ? "success"
    : state === "failed"
      ? "danger"
      : state === "queued" || state === "running"
        ? "warning"
        : "info";
const unixTime = (value?: number, seconds = true) =>
  value
    ? formatPanelDateTime(value * 1000, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", ...(seconds ? { second: "2-digit" } : {}) }).replaceAll("/", "-")
    : "尚未执行";
const displayNow = ref(Date.now());
const nextRunTime = (item: Schedule) => !item.enabled ? "已停用"
  : validScheduleTimestamp(item.next_run_at) ? unixTime(item.next_run_at, false) : "时间待更新";
const nextRunHint = (item: Schedule) => item.enabled ? scheduleNextRunHint(item.next_run_at, displayNow.value) : "";
const lastRunLabel = (state: string) => state === "succeeded" ? "执行成功"
  : state === "failed" ? "执行失败" : stateName[state] || "未知状态";
const lastRunTime = (item: Schedule, seconds = true) => {
  const run = lastRun(item);
  if (!run) return "暂无执行记录";
  if (run.state === "queued") return "尚未开始";
  const at = run.finished_at || run.started_at;
  return validScheduleTimestamp(at) ? unixTime(at, seconds) : "执行时间未记录";
};
const runDuration = (run: Run) => {
  if (run.state === "queued") return "尚未开始";
  if (run.state === "running") return "执行中";
  const start = run.started_at, end = run.finished_at;
  return typeof start === "number" && typeof end === "number" && Number.isFinite(start) && Number.isFinite(end) && start > 0 && end >= start
    ? `${end - start} 秒` : "—";
};
const runTime = (run: Run) => run.state === "queued" ? "尚未开始"
  : validScheduleTimestamp(run.started_at || run.finished_at) ? unixTime(run.started_at || run.finished_at) : "执行时间未记录";
const runResult = (run: Run) => {
  if (run.error) return run.error;
  const log = run.log || "等待执行";
  if (!log.startsWith("MariaDB SQL 备份、大小与 SHA-256 已核对：")) return log;
  const database = log.match(/"database_name":"([^"]+)"/)?.[1];
  const bytes = Number(log.match(/"bytes":(\d+)/)?.[1] || 0);
  const sha = log.match(/"sha256":"([a-f0-9]+)/)?.[1];
  const details = [
    database,
    bytes ? `${(bytes / 1024).toFixed(1)} KiB` : "",
    sha ? `SHA-256 ${sha.slice(0, 12)}…` : "摘要已核对",
  ].filter(Boolean);
  return `MariaDB SQL 备份成功 · ${details.join(" · ")}`;
};
async function refresh(forceStatistics = false) {
  if (loading.value || disposed || !props.actor) return;
  const epoch = sessionEpoch;
  if (!statisticsRangeOpen.value) void refreshStatistics(forceStatistics);
  loading.value = true;
  try {
    const [scheduleData, runData, databaseData, siteData, remoteData, mariaDBData, mariaDBInstanceData] =
      await Promise.all([
        props.api<{ schedules: Schedule[]; latest_runs: unknown }>("/schedules"),
        props.api<{ runs: Run[]; order: unknown }>("/schedules/runs?limit=100"),
        props.api<DatabaseData>("/databases"),
        props.api<Site[]>("/sites"),
        props.api<{ remotes: BackupRemote[] }>("/backups/remotes"),
        props.api<{ databases: MariaDBDatabase[] }>("/mariadb/databases"),
        props.api<{ instances: MariaDBInstance[] }>("/mariadb/instances"),
      ]);
    if (disposed || epoch !== sessionEpoch) return;
    const latest = checkedScheduleLatest(scheduleData.schedules, scheduleData.latest_runs);
    const recent = checkedRecentScheduleRuns(runData.runs, runData.order);
    schedules.value = scheduleData.schedules;
    latestRuns.value = latest;
    runs.value = recent;
    historyPage.value = Math.min(historyPage.value, historyPages.value);
    databases.value = databaseData;
    sites.value = siteData;
    remotes.value = remoteData.remotes;
    mariadbDatabases.value = mariaDBData.databases;
    mariadbInstances.value = mariaDBInstanceData.instances;
    loaded.value = true;
    error.value = "";
  } catch (e) {
    if (!disposed && epoch === sessionEpoch) error.value = (e as Error).message;
  } finally {
    if (!disposed && epoch === sessionEpoch) loading.value = false;
  }
}
function createSchedule() {
  draft.value = freshDraft();
  draft.value.target_id = readyDatabases.value[0]?.id || "";
  editing.value = false;
  dialogOpen.value = true;
}
function saveTaskSettings() {
  if (!taskSettings.value.timezone.trim()) { ElMessage.error("请选择默认时区"); return; }
  localStorage.setItem("panel-schedule-defaults", JSON.stringify(taskSettings.value));
  taskSettingsOpen.value = false;
  ElMessage.success("新建任务默认值已保存到当前浏览器");
}
function chooseKind(kind: Schedule["kind"]) {
  draft.value.kind = kind;
  draft.value.script_site_id = "";
  if (kind === "admin_script") {
    draft.value.target_id = "00000000000000000000000000000000";
    draft.value.retention_count = 1;
    draft.value.timeout_seconds ||= 30;
  } else {
    draft.value.target_id =
      kind !== "database_backup"
        ? readySites.value[0]?.id || ""
        : draft.value.database_engine === "mariadb"
          ? readyMariaDBDatabases.value[0]?.id || ""
          : readyDatabases.value[0]?.id || "";
  }
  if (kind !== "database_backup" && kind !== "site_backup") {
    draft.value.remote_id = "";
  }
}
function editSchedule(item: Schedule) {
  draft.value = { ...item, day_of_month: item.day_of_month || 1 };
  editing.value = true;
  dialogOpen.value = true;
}
async function save() {
  if (saving.value) return;
  saving.value = true;
  try {
    const path = editing.value ? `/schedules/${draft.value.id}` : "/schedules";
    await props.api(path, editing.value ? "PUT" : "POST", schedulePayload(draft.value));
    dialogOpen.value = false;
    await refresh();
    ElMessage.success(editing.value ? "计划任务已更新" : "计划任务已创建");
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    saving.value = false;
  }
}
async function toggle(item: Schedule, enabled: boolean) {
  try {
    await props.api(`/schedules/${item.id}`, "PUT", { ...item, enabled });
    await refresh();
    ElMessage.success(enabled ? "计划任务已启用" : "计划任务已停用");
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}
function selectSchedules(rows: Schedule[]) {
  if (window.innerWidth <= 760) return;
  selectedScheduleIDs.value = rows.map(item => item.id);
}
function selectScheduleCard(id: string, checked: boolean) {
  selectedScheduleIDs.value = checked ? [...new Set([...selectedScheduleIDs.value, id])] : selectedScheduleIDs.value.filter(value => value !== id);
}
async function batchSetEnabled(enabled: boolean) {
  const targets = selectedSchedules.value;
  if (!targets.length || batchBusy.value) return;
  if (targets.length > 50) { ElMessage.error("一次最多处理 50 个计划任务"); return; }
  try {
    await ElMessageBox.confirm(`将${enabled ? '启用' : '停用'}所选 ${targets.length} 个计划任务；已处于目标状态的任务会跳过。`, `批量${enabled ? '启用' : '停用'}任务`, { type: "warning", confirmButtonText: "确认执行", cancelButtonText: "取消" });
  } catch { return; }
  batchBusy.value = true;
  let changed = 0, skipped = 0, failed = 0;
  for (const item of targets) {
    if (item.enabled === enabled) { skipped++; continue; }
    try {
      await props.api(`/schedules/${item.id}`, "PUT", { ...item, enabled });
      changed++;
    } catch { failed++; }
  }
  selectedScheduleIDs.value = [];
  scheduleTable.value?.clearSelection();
  await refresh();
  batchBusy.value = false;
  const summary = `已${enabled ? '启用' : '停用'} ${changed} 项，跳过 ${skipped} 项，失败 ${failed} 项`;
  if (failed) ElMessage.error(summary);
  else ElMessage.success(summary);
}
async function refreshScheduleLogs(cursors = scheduleLogsCursors.value) {
  const id = scheduleLogsTarget.value?.id;
  if (!id || !scheduleLogsOpen.value) return;
  const serial = ++scheduleLogsSerial;
  scheduleLogsLoading.value = true; scheduleLogsError.value = "";
  try {
    const before = cursors.at(-1);
    const response = await props.api<unknown>(`/schedules/${id}/runs?limit=100${before ? `&before=${before}` : ""}`);
    if (serial !== scheduleLogsSerial || !scheduleLogsOpen.value || scheduleLogsTarget.value?.id !== id) return;
    const page = checkedScheduleRunPage(response, id);
    scheduleLogs.value = page.runs; scheduleLogsNext.value = page.next_before || ""; scheduleLogsCursors.value = [...cursors];
  } catch (e) {
    if (serial === scheduleLogsSerial && scheduleLogsOpen.value && scheduleLogsTarget.value?.id === id) scheduleLogsError.value = (e as Error).message;
  } finally { if (serial === scheduleLogsSerial) scheduleLogsLoading.value = false; }
}
function openScheduleLogs(item: {id:string;name:string}) {
  scheduleLogsTarget.value = item;
  scheduleLogs.value = []; scheduleLogsError.value = "";
  scheduleLogsCursors.value = [""]; scheduleLogsNext.value = "";
  scheduleLogsOpen.value = true;
  void refreshScheduleLogs();
}
async function inspectLogRun(run: Run) {
    if (logInspectionBusy.value)
        return;
    const request = ++logInspectionRequest;
    logInspection.value = null;
    logInspectionError.value = "";
    logContinuationAcknowledged.value = false;
    logInspectedRunState.value = run.state;
    logInspectionOpen.value = true;
    logInspectionBusy.value = true;
    try {
        const result = await props.api<LogInspection>(`/schedules/runs/${run.id}/log-cleanup`);
        if (request === logInspectionRequest && logInspectionOpen.value)
            logInspection.value = result;
    }
    catch (e) {
        if (request === logInspectionRequest && logInspectionOpen.value)
            logInspectionError.value = (e as Error).message;
    }
    finally {
        if (request === logInspectionRequest)
            logInspectionBusy.value = false;
    }
}

function closeLogInspection() {
    logInspectionRequest++;
    logInspectionBusy.value = false;
    logInspection.value = null;
    logInspectionError.value = "";
    logContinuationAcknowledged.value = false;
    logInspectedRunState.value = "";
}

async function continueLogRun() {
    const item = logInspection.value;
    if (!item?.plan_sha256 || !logContinuationAcknowledged.value || logContinuationBusy.value)
        return;
    const request = logInspectionRequest;
    logContinuationBusy.value = true;
    logInspectionError.value = "";
    try {
        await props.api(`/schedules/runs/${item.request_id}/log-cleanup/continue`, "POST", {
            request_id: item.request_id, site_id: item.site_id, plan_sha256: item.plan_sha256, acknowledge_unknown: true,
        });
        const checked = await props.api<LogInspection>(`/schedules/runs/${item.request_id}/log-cleanup`);
        if (request === logInspectionRequest && logInspectionOpen.value) {
            logInspection.value = checked;
            logContinuationAcknowledged.value = false;
            ElMessage.success("已保存后续可继续的核实证据；原操作仍为未知结果");
        }
    }
    catch (e) {
        if (request === logInspectionRequest && logInspectionOpen.value)
            logInspectionError.value = (e as Error).message;
    }
    finally {
        logContinuationBusy.value = false;
    }
}

function olderScheduleLogs() { if (scheduleLogsNext.value && !scheduleLogsLoading.value) void refreshScheduleLogs([...scheduleLogsCursors.value, scheduleLogsNext.value]); }
function newerScheduleLogs() { if (scheduleLogsCursors.value.length > 1 && !scheduleLogsLoading.value) void refreshScheduleLogs(scheduleLogsCursors.value.slice(0, -1)); }
watch(scheduleLogsOpen, open => { if (!open) { scheduleLogsSerial++; scheduleLogsLoading.value = false; } });
async function runNow(item: Schedule) {
  if (!canRunNow.value || !runRequests.value) return;
  const epoch = sessionEpoch;
  const target = [scheduleKindLabel(item), item.target_name || (item.script_site_id ? "原网站" : item.kind === "admin_script" ? "受限 panel-task 用户" : "原目标"),
    `目标 ${item.script_site_id || item.target_id}`, item.instance_id ? `实例 ${item.instance_name || item.instance_id} / ${item.instance_id} / ${item.release_id || "原版本"}` : ""].filter(Boolean).join(" · ");
  try {
    await runRequests.value.begin({schedule_id:item.id,expected_revision:item.revision,name:item.name,kind:item.kind,target_summary:target});
    if (!disposed && epoch === sessionEpoch) runPickerOpen.value = false;
  } catch (e) { if (!disposed && epoch === sessionEpoch) ElMessage.error((e as Error).message); }
}
function runRegistered() {
  runPickerOpen.value = false;
  ElMessage.success("执行请求已登记，请查看原运行");
  void refresh();
}
watch(() => [props.actor, props.csrf], () => {
  sessionEpoch++; loading.value = false; loaded.value = false; schedules.value = []; runs.value = []; latestRuns.value = {};
  cancelStatisticsRead(); statistics.value = null; statisticsLoadedKey.value = "";
  scheduleLogsSerial++; scheduleLogsLoading.value = false; scheduleLogsOpen.value = false;
  runPickerOpen.value = false; dialogOpen.value = false; error.value = "";
  void refresh();
});
async function remove(item: Schedule) {
  try {
    const { value } = await ElMessageBox.prompt(
      `删除后不会再自动执行；已成功保留的备份仍归数据库管理。请输入“${item.name}”确认。`,
      "删除计划任务",
      {
        confirmButtonText: "删除",
        cancelButtonText: "取消",
        type: "warning",
        inputValidator: (value) =>
          value === item.name || "请输入完全一致的计划名称",
      },
    );
    await props.api(`/schedules/${item.id}`, "DELETE", {
      revision: item.revision,
      confirm_name: value,
    });
    await refresh();
    ElMessage.success("计划任务已删除");
  } catch (e) {
    if (e !== "cancel" && e !== "close") ElMessage.error((e as Error).message);
  }
}
let timer: ReturnType<typeof setInterval>;
onMounted(() => {
  void refresh();
  timer = setInterval(() => {
    displayNow.value = Date.now();
    if (!selectedScheduleIDs.value.length && !batchBusy.value) void refresh();
  }, 5000);
});
onUnmounted(() => { disposed = true; sessionEpoch++; clearInterval(timer); statisticsDisposed = true; cancelStatisticsRead(); scheduleLogsSerial++; });
defineExpose({ refresh, createSchedule, canRunNow, openRunPicker: () => { if (canRunNow.value) runPickerOpen.value = true; }, openTaskSettings: () => { taskSettingsOpen.value = true; } });
</script>

<template>
  <div class="schedule-page">
    <el-alert
      v-if="error"
      :title="error"
      type="error"
      :closable="false"
      show-icon
    />
    <section class="panel-card schedule-toolbar">
      <h2>计划任务</h2>
      <el-button type="primary" :disabled="!loaded" @click="createSchedule">创建计划任务</el-button>
    </section>
    <ScheduleRunRequests ref="runRequests" :actor="actor" :csrf="csrf" :api="api" @registered="runRegistered" @showlogs="(id, name) => openScheduleLogs({id, name})" @viewjob="id => $emit('viewjob', id)" />
    <div class="schedule-summary">
      <article class="panel-card">
        <span class="schedule-summary-icon green"><i class="schedule-summary-symbol calendar" aria-hidden="true"></i></span>
        <div>
          <small>总任务</small><strong>{{ loaded ? schedules.length : "—" }}</strong>
        </div>
      </article>
      <article class="panel-card">
        <span class="schedule-summary-icon green"><i class="schedule-summary-symbol play" aria-hidden="true"></i></span>
        <div>
          <small>启用中</small
          ><strong>{{ loaded ? schedules.filter((item) => item.enabled).length : "—" }}</strong>
        </div>
      </article>
      <article class="panel-card">
        <span class="schedule-summary-icon blue"><i class="schedule-summary-symbol clock" aria-hidden="true"></i></span>
        <div>
          <small>今日执行</small
          ><strong>{{
            statisticsReady ? statistics?.today_started : "—"
          }}</strong>
        </div>
      </article>
      <article class="panel-card">
        <span class="schedule-summary-icon red"><i class="schedule-summary-symbol warning" aria-hidden="true"></i></span>
        <div>
          <small>失败任务</small
          ><strong>{{
            statisticsReady ? statistics?.failed_last_7_days : "—"
          }}</strong
          ><span>最近 7 天</span>
        </div>
      </article>
    </div>
    <section class="panel-card schedule-list">
      <div class="schedule-filters">
        <label>任务类型：<el-select v-model="kindFilter" aria-label="任务类型筛选"><el-option value="all" label="全部类型" /><el-option value="site_backup" label="网站备份" /><el-option value="database_backup" label="数据库备份" /><el-option value="log_cleanup" label="日志清理" /><el-option value="admin_script" label="系统维护" /></el-select></label>
        <label>任务状态：<el-select v-model="statusFilter" aria-label="任务状态筛选"><el-option value="all" label="全部状态" /><el-option value="enabled" label="启用中" /><el-option value="disabled" label="已停用" /></el-select></label>
        <el-input v-model="searchText" clearable aria-label="搜索任务" placeholder="搜索任务名称或目标..."><template #suffix><el-icon aria-hidden="true"><Search /></el-icon></template></el-input>
        <el-button type="primary" :icon="Refresh" :loading="loading" @click="refresh(true)">刷新列表</el-button>
      </div>
      <el-table ref="scheduleTable" :data="filteredSchedules" row-key="id" :max-height="292" :empty-text="!loaded ? (error ? '读取失败，请刷新重试。' : '正在读取计划任务…') : schedules.length ? '没有符合筛选条件的计划任务。' : '还没有计划任务。'" @selection-change="selectSchedules">
        <el-table-column type="selection" width="49" reserve-selection />
        <el-table-column label="任务名称" width="176">
          <template #default="{ row }">
            <el-button class="schedule-name" link type="primary" :aria-label="row.name" :title="`${row.name} · ${scheduleTargetSummary(row)}`" @click="editSchedule(row)">{{ row.name }}</el-button>
          </template>
        </el-table-column>
        <el-table-column label="类型" width="157"><template #default="{ row }"><span class="schedule-kind-label"><PanelIcon :name="row.kind === 'site_backup' ? 'files' : row.kind === 'database_backup' ? 'databases' : 'audit'" />{{ scheduleKindLabel(row) }}</span></template></el-table-column>
        <el-table-column label="执行周期" width="194">
          <template #default="{ row }">
            <span :title="`任务时区：${row.timezone}`">{{ scheduleText(row) }}</span>
            <span class="table-secondary schedule-cron" :title="`任务时区：${row.timezone}；等价 Cron 表达式：${scheduleCron(row)}，由面板调度器执行`" :aria-label="`等价 Cron：${scheduleCron(row)}，时区 ${row.timezone}`">{{ scheduleCron(row) }}</span>
          </template>
        </el-table-column>
        <el-table-column label="上次执行" width="212">
          <template #default="{ row }"><span :title="lastRunTime(row)">{{ lastRunTime(row, false) }}</span><span v-if="lastRun(row)" class="table-secondary schedule-last-result" :class="`schedule-last-${stateType(lastRun(row)!.state)}`"><el-icon aria-hidden="true"><component :is="lastRun(row)!.state === 'succeeded' ? CircleCheckFilled : lastRun(row)!.state === 'failed' ? CircleCloseFilled : lastRun(row)!.state === 'queued' || lastRun(row)!.state === 'running' ? Clock : WarningFilled" /></el-icon>{{ lastRunLabel(lastRun(row)!.state) }}</span></template>
        </el-table-column>
        <el-table-column label="下次执行" width="210">
          <template #default="{ row }"><span :title="`任务时区：${row.timezone}；时间按面板时区显示；${validScheduleTimestamp(row.next_run_at) ? unixTime(row.next_run_at) : '时间待更新'}`">{{ nextRunTime(row) }}</span><span v-if="nextRunHint(row)" class="table-secondary schedule-next-hint" title="按当前设备时间估算，实际执行以调度器为准">{{ nextRunHint(row) }}</span></template>
        </el-table-column>
        <el-table-column label="状态" width="150">
          <template #default="{ row }">
            <span class="schedule-enabled-state"><el-switch
              :model-value="row.enabled"
              aria-label="启用计划"
              @change="toggle(row, Boolean($event))"
            /><span>{{ row.enabled ? "启用" : "停用" }}</span></span>
          </template>
        </el-table-column>
        <el-table-column label="操作" min-width="254" fixed="right" header-align="right" align="right">
          <template #default="{ row }">
            <div class="schedule-row-actions">
            <el-button link type="primary" aria-label="立即执行" :disabled="!canRunNow" @click="runNow(row)">执行</el-button><el-divider direction="vertical" aria-hidden="true" />
            <el-button link type="primary" @click="editSchedule(row)"
              >编辑</el-button
            ><el-divider direction="vertical" aria-hidden="true" />
            <el-button link type="primary" @click="openScheduleLogs(row)">日志</el-button>
            <el-divider direction="vertical" aria-hidden="true" /><el-dropdown trigger="click" @command="(command: string) => { if (command === 'delete') remove(row); }"><el-button link type="primary" aria-label="更多操作">更多<el-icon aria-hidden="true"><ArrowDown /></el-icon></el-button><template #dropdown><el-dropdown-menu><el-dropdown-item command="delete">删除任务</el-dropdown-item></el-dropdown-menu></template></el-dropdown>
            </div>
          </template>
        </el-table-column>
      </el-table>
      <div v-if="selectedSchedules.length" class="schedule-batch-toolbar"><el-dropdown trigger="click" :disabled="batchBusy" @command="(command: string) => batchSetEnabled(command === 'enable')"><el-button :disabled="batchBusy" :loading="batchBusy">批量操作⌄</el-button><template #dropdown><el-dropdown-menu><el-dropdown-item command="enable">启用选中任务</el-dropdown-item><el-dropdown-item command="disable">停用选中任务</el-dropdown-item></el-dropdown-menu></template></el-dropdown><span>已选 {{ selectedSchedules.length }} 项</span></div>
      <div class="schedule-cards">
        <article v-for="item in filteredSchedules" :key="item.id" class="schedule-card">
          <div class="schedule-card-head">
            <el-checkbox :model-value="selectedScheduleIDs.includes(item.id)" :aria-label="`选择任务 ${item.name}`" @change="selectScheduleCard(item.id, Boolean($event))" />
            <div>
              <strong>{{ item.name }}</strong
              ><small
                >{{ item.target_name
                }}<template v-if="item.remote_name">
                  · {{ item.remote_name }}</template
                ></small
              >
            </div>
            <el-switch
              :model-value="item.enabled"
              aria-label="启用计划"
              @change="toggle(item, Boolean($event))"
            />
          </div>
          <dl>
            <div>
              <dt>执行周期</dt>
              <dd>{{ scheduleText(item) }}</dd>
            </div>
            <div>
              <dt>时区</dt>
              <dd>{{ item.timezone }}</dd>
            </div>
            <div>
              <dt>保留数量</dt>
              <dd>
                {{
                  item.kind === "admin_script"
                    ? "—"
                    : `${item.retention_count} ${item.kind === "log_cleanup" ? "天" : "份"}`
                }}
              </dd>
            </div>
            <div>
              <dt>上次执行</dt>
              <dd>{{ lastRunTime(item) }}<span v-if="lastRun(item)" class="table-secondary schedule-last-result" :class="`schedule-last-${stateType(lastRun(item)!.state)}`"><el-icon aria-hidden="true"><component :is="lastRun(item)!.state === 'succeeded' ? CircleCheckFilled : lastRun(item)!.state === 'failed' ? CircleCloseFilled : lastRun(item)!.state === 'queued' || lastRun(item)!.state === 'running' ? Clock : WarningFilled" /></el-icon>{{ lastRunLabel(lastRun(item)!.state) }}</span></dd>
            </div>
            <div>
              <dt>下次执行</dt>
              <dd>
                {{ nextRunTime(item) }}<span v-if="nextRunHint(item)" class="table-secondary schedule-next-hint" title="按当前设备时间估算，实际执行以调度器为准">{{ nextRunHint(item) }}</span>
              </dd>
            </div>
          </dl>
          <div class="schedule-card-actions">
            <el-button size="small" type="primary" plain :disabled="!canRunNow" @click="runNow(item)"
              >立即执行</el-button
            >
            <el-button size="small" @click="editSchedule(item)">编辑</el-button>
            <el-button size="small" @click="openScheduleLogs(item)">日志</el-button>
            <el-button size="small" type="danger" plain @click="remove(item)"
              >删除</el-button
            >
          </div>
        </article>
        <el-empty v-if="!filteredSchedules.length" :description="schedules.length ? '没有符合筛选条件的计划任务' : '还没有计划任务'" />
      </div>
    </section>
    <ScheduleRetention :api="props.api" />
    <section class="panel-card run-history">
      <div class="card-heading">
        <div>
          <h2 title="最近100条，按提交顺序显示；时间采用实际开始或结束记录">最近执行日志</h2>
        </div>
        <div v-if="historyPages > 1" class="run-history-pages" aria-label="执行记录分页">
          <el-button size="small" :disabled="historyPage === 1" @click="historyPage--">上一页</el-button>
          <span>{{ historyPage }} / {{ historyPages }}</span>
          <el-button size="small" :disabled="historyPage === historyPages" @click="historyPage++">下一页</el-button>
        </div>
      </div>
      <el-table :data="visibleRuns" :empty-text="!loaded ? (error ? '读取失败，请刷新重试。' : '正在读取执行记录…') : '还没有执行记录。'">
        <el-table-column label="时间" min-width="165">
          <template #default="{ row }"><span :title="`计划时间：${unixTime(row.scheduled_for)}`">{{ runTime(row) }}</span></template>
        </el-table-column>
        <el-table-column label="任务名称" min-width="160" show-overflow-tooltip>
          <template #default="{ row }"><span class="run-task-name">{{ row.schedule_name }}</span><small class="run-trigger">{{ row.trigger === 'manual' ? '手动' : '定时' }}</small></template>
        </el-table-column>
        <el-table-column label="执行结果" width="90">
          <template #default="{ row }"><span class="run-state" :class="row.state"><el-icon><component :is="row.state === 'succeeded' ? CircleCheckFilled : row.state === 'failed' ? CircleCloseFilled : row.state === 'queued' || row.state === 'running' ? Clock : WarningFilled" /></el-icon>{{ stateName[row.state] }}</span></template>
        </el-table-column>
        <el-table-column label="耗时" width="80"><template #default="{ row }">{{ runDuration(row) }}</template></el-table-column>
        <el-table-column label="日志信息" min-width="230">
          <template #default="{ row }"
            ><span class="run-result-text" :title="runResult(row)" :class="{ 'run-error': row.error }">{{
              runResult(row)
            }}</span></template
          >
        </el-table-column>
      </el-table>
      <div class="run-cards">
        <article v-for="run in visibleRuns" :key="run.id" class="run-card">
          <div>
            <strong>{{ run.schedule_name }}</strong
            ><el-tag :type="stateType(run.state)" size="small">{{
              stateName[run.state]
            }}</el-tag>
          </div>
          <p>
            {{ run.trigger === "manual" ? "手动触发" : "定时触发" }} ·
            {{ runTime(run) }} · 耗时：{{ runDuration(run) }}
          </p>
          <small :class="{ 'run-error': run.error }">{{ runResult(run) }}</small>
        </article>
        <el-empty v-if="!runs.length" :description="!loaded ? (error ? '读取失败，请刷新重试' : '正在读取执行记录…') : '还没有执行记录'" />
      </div>
    </section>
    <section class="panel-card run-statistics" :aria-busy="statisticsLoading">
      <div class="card-heading">
        <div class="statistics-heading-title">
          <h2>执行结果统计</h2>
          <small v-if="statisticsLoading" role="status">更新中</small>
        </div>
        <el-segmented v-model="statisticsSelection" aria-label="统计时间范围" :options="[{ label: '近7天', value: '7' }, { label: '近30天', value: '30' }, { label: '自定义', value: 'custom' }]" @change="selectStatisticsPeriod" />
      </div>
      <p v-if="statisticsPeriod === 'custom' && statisticsRange" class="statistics-range-caption">{{ statisticsRange[0] }} 至 {{ statisticsRange[1] }} · {{ panelTimeZone }} <el-button link type="primary" @click="openStatisticsRange">修改范围</el-button></p>
      <div class="run-statistics-body">
        <div class="statistics-ring" role="img" :aria-label="statisticsReady ? `共${statistics?.total}次；成功${statisticCount('succeeded')}、失败${statisticCount('failed')}、跳过${statisticCount('skipped')}` : statisticsError ? '统计读取失败' : '正在读取统计'">
          <el-progress class="statistics-ring-base" type="circle" :width="150" :stroke-width="20" color="var(--el-fill-color-light)" :percentage="100" :show-text="false" aria-hidden="true" />
          <el-progress v-for="part in statisticsParts" :key="part.state" class="statistics-ring-part" :style="{ transform: `rotate(${part.rotation}deg)` }" type="circle" :width="150" :stroke-width="20" stroke-linecap="butt" :color="part.color" :percentage="part.percentage" :show-text="false" aria-hidden="true" />
          <div class="statistics-ring-value" aria-hidden="true"><strong>{{ statisticsReady ? statistics?.total : '—' }}</strong><small>{{ statisticsReady ? '总执行次数' : statisticsError ? '读取失败' : '读取中' }}</small></div>
        </div>
        <div>
          <span
            ><i class="success"></i>成功
            <b>{{
              statisticsReady ? statisticCount("succeeded") : "—"
            }}</b><em>{{ statisticsReady ? `${statisticPercentage('succeeded').toFixed(1)}%` : '—' }}</em></span
          ><span
            ><i class="failed"></i>失败
            <b>{{
              statisticsReady ? statisticCount("failed") : "—"
            }}</b><em>{{ statisticsReady ? `${statisticPercentage('failed').toFixed(1)}%` : '—' }}</em></span
          ><span
            ><i class="skipped"></i>跳过
            <b>{{
              statisticsReady ? statisticCount("skipped") : "—"
            }}</b><em>{{ statisticsReady ? `${statisticPercentage('skipped').toFixed(1)}%` : '—' }}</em></span
          >
        </div>
      </div>
      <div v-if="statisticsError" class="statistics-read-error" role="status"><span>{{ statisticsError }}</span><el-button link type="primary" @click="refreshStatistics(true)">重试统计</el-button></div>
    </section>
    <el-dialog v-model="statisticsRangeOpen" title="自定义统计范围" width="540px" :style="{ maxWidth: 'calc(100vw - 32px)' }" @close="closeStatisticsRange">
      <p class="statistics-range-help">统计采用界面时区：{{ panelTimeZone }}。可选择最多366天，按实际完成时间汇总结果。</p>
      <el-form label-position="top" class="statistics-date-fields">
        <el-form-item label="开始日期"><el-date-picker v-model="statisticsDraftFrom" type="date" value-format="YYYY-MM-DD" :automatic-dropdown="false" aria-label="统计开始日期" placeholder="选择开始日期" :disabled-date="statisticsDisabledDate" /></el-form-item>
        <el-form-item label="结束日期"><el-date-picker v-model="statisticsDraftTo" type="date" value-format="YYYY-MM-DD" :automatic-dropdown="false" aria-label="统计结束日期" placeholder="选择结束日期" :disabled-date="statisticsDisabledDate" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="statisticsRangeOpen = false">取消</el-button><el-button type="primary" :loading="statisticsLoading" :disabled="!statisticsDraftFrom || !statisticsDraftTo" @click="applyStatisticsRange">应用范围</el-button></template>
    </el-dialog>
    <el-dialog v-model="runPickerOpen" title="立即执行计划任务" width="min(520px, 94vw)">
      <div class="run-picker-list">
        <button v-for="item in schedules.filter((entry) => entry.enabled)" :key="item.id" type="button" :disabled="!canRunNow" @click="runNow(item)"><strong>{{ item.name }}</strong><small>{{ scheduleText(item) }} · {{ item.target_name }}</small></button>
        <el-empty v-if="!schedules.some((item) => item.enabled)" description="暂无已启用的计划任务" />
      </div>
    </el-dialog>
    <el-dialog v-model="scheduleLogsOpen" :title="`${scheduleLogsTarget?.name || '任务'} · 执行日志`" width="min(720px, 96vw)">
      <p v-if="scheduleLogsCursors.length > 1" class="schedule-history-page">第 {{ scheduleLogsCursors.length }} 页</p>
      <p v-if="scheduleLogsLoading" class="schedule-log-status" role="status">加载执行记录…</p>
      <el-alert v-else-if="scheduleLogsError" :title="scheduleLogsError" type="error" :closable="false" show-icon />
      <p v-else-if="!scheduleLogs.length" class="schedule-log-status" role="status">暂无执行记录</p>
      <el-table v-if="scheduleLogs.length" class="schedule-log-table" :data="scheduleLogs" max-height="440" :aria-busy="scheduleLogsLoading">
        <el-table-column label="时间" min-width="160"><template #default="{ row }">{{ runTime(row) }}</template></el-table-column>
        <el-table-column label="触发" width="80"><template #default="{ row }">{{ row.trigger === 'manual' ? '手动' : '计划' }}</template></el-table-column>
        <el-table-column label="结果" width="90"><template #default="{ row }">{{ stateName[row.state] }}</template></el-table-column>
        <el-table-column label="详情" min-width="220" show-overflow-tooltip><template #default="{ row }">{{ runResult(row) }}</template></el-table-column>
        <el-table-column v-if="scheduleLogs.some(run => run.log_cleanup)" label="文件核对" width="124">
          <template #default="{ row }">
            <el-button v-if="row.log_cleanup" link type="primary" :disabled="logInspectionBusy" @click="inspectLogRun(row)">
              日志文件核对
            </el-button>
          </template>
        </el-table-column>
      </el-table>
      <div v-if="scheduleLogs.length" class="schedule-log-cards" :aria-busy="scheduleLogsLoading">
        <article v-for="run in scheduleLogs" :key="run.id" class="run-card">
          <div>
            <strong>{{ stateName[run.state] }}</strong>
            <span>{{ run.trigger === 'manual' ? '手动' : '计划' }}</span>
          </div>
          <p>{{ runTime(run) }}</p>
          <small :class="{ 'run-error': run.error }">{{ runResult(run) }}</small>
          <el-button v-if="run.log_cleanup" link type="primary" :disabled="logInspectionBusy" @click="inspectLogRun(run)">
            日志文件核对
          </el-button>
        </article>
      </div>
      <template #footer><el-button :disabled="scheduleLogsLoading || scheduleLogsCursors.length === 1" @click="newerScheduleLogs">上一页</el-button><el-button :disabled="scheduleLogsLoading || !scheduleLogsNext" @click="olderScheduleLogs">下一页</el-button><el-button :loading="scheduleLogsLoading" @click="refreshScheduleLogs([''])">最新记录</el-button><el-button @click="scheduleLogsOpen = false">关闭</el-button></template>
    </el-dialog>
    <el-dialog v-model="logInspectionOpen" title="日志文件核对" width="min(960px, 96vw)" top="4vh" :style="{ maxHeight: '92vh', overflowY: 'auto' }" destroy-on-close @close="closeLogInspection">
      <el-alert title="默认只读核对，不读取日志正文。下方的继续执行核实仅追加证据：不清除未知记录，不重新执行轮转或删除，不发送信号。" type="info" :closable="false" show-icon />
      <p v-if="logInspectionBusy" role="status">正在核对记录和文件身份…</p>
      <el-alert v-if="logInspectionError" :title="logInspectionError" type="error" :closable="false" show-icon />
      <template v-if="logInspection">
        <p>操作状态：{{ logOperationState[logInspection.state] || '不可核实' }} · 记录保留期：{{ logInspection.retention_days || '未记录' }} 天</p>
        <p>操作标识：<code>{{ logInspection.request_id }}</code></p>
        <p v-if="logInspection.plan_sha256">计划 SHA-256：<code>{{ logInspection.plan_sha256 }}</code></p>
        <el-alert v-if="logInspection.state !== 'completed'" title="未当作已成功完成。无持久记录也不能证明旧版本没有执行过；请保留当前文件和操作记录，核对后再处理。" type="warning" :closable="false" show-icon />
        <p v-if="logInspection.result">保存的完成结果：轮转 {{ logInspection.result.rotated }} 个，删除 {{ logInspection.result.deleted }} 个，释放 {{ logInspection.result.deleted_bytes }} 字节。</p>
        <el-alert v-if="logInspection.continuation" :title="`已于 ${formatPanelDateTime(logInspection.continuation.verified_at)} 核实后续新任务可继续；原操作仍未当作成功。新任务按自己的固定标识执行，旧任务不会重放。`" type="info" :closable="false" show-icon />
        <p v-if="logInspection.continuation">核实证据 SHA-256：<code>{{ logInspection.continuation.evidence_sha256 }}</code></p>
        <el-table class="log-inspection-table" :data="logInspection.files" max-height="min(32vh, 240px)" empty-text="没有可核实的持久文件计划">
          <el-table-column prop="name" label="计划文件名" min-width="280" show-overflow-tooltip />
          <el-table-column label="操作" width="90"><template #default="{ row }">{{ row.role === 'rotation' ? '轮转' : '过期清理' }}</template></el-table-column>
          <el-table-column label="当前路径" min-width="180"><template #default="{ row }">{{ logFileState[row.state] || '不可核实' }}</template></el-table-column>
          <el-table-column label="轮转归档" min-width="180"><template #default="{ row }">{{ row.archive_state ? logFileState[row.archive_state] || '不可核实' : '不涉及' }}</template></el-table-column>
          <el-table-column prop="planned_bytes" label="计划时字节" width="115" />
        </el-table>
        <div class="log-inspection-cards">
          <dl v-for="file in logInspection.files" :key="file.name" class="log-inspection-file">
            <dt>计划文件</dt><dd><code>{{ file.name }}</code></dd>
            <dt>操作</dt><dd>{{ file.role === 'rotation' ? '轮转' : '过期清理' }}</dd>
            <dt>当前路径</dt><dd>{{ logFileState[file.state] || '不可核实' }}</dd>
            <template v-if="file.archive_state">
              <dt>轮转归档</dt><dd>{{ logFileState[file.archive_state] || '不可核实' }}</dd>
            </template>
            <dt>计划字节</dt><dd>{{ file.planned_bytes }}</dd>
          </dl>
          <el-empty v-if="!logInspection.files.length" description="没有可核实的持久文件计划" />
        </div>
        <div class="log-continuation" v-if="['running','unknown'].includes(logInspection.state) && !logInspection.continuation && logInspectedRunState === 'failed'">
          <p>执行器将重新验证 Nginx 主进程、当前日志与原归档身份，并检查归档是否仍有写入句柄。条件不满足时保留阻塞；不会补删文件或重新轮转。</p>
          <el-checkbox v-model="logContinuationAcknowledged" :disabled="logContinuationBusy">我确认原操作仍是未知结果，只请求核实后续新任务是否可以继续</el-checkbox>
          <el-button type="primary" :loading="logContinuationBusy" :disabled="!logContinuationAcknowledged || logInspectionBusy" @click="continueLogRun">核实后续可继续条件</el-button>
        </div>
      </template>
      <template #footer><el-button @click="logInspectionOpen = false">关闭</el-button></template>
    </el-dialog>
    <el-dialog v-model="taskSettingsOpen" title="新建任务默认设置" width="460px">
      <p class="run-picker-help">这些默认值保存在当前浏览器，只影响之后新建的任务。已创建任务保持原设置。</p>
      <el-form label-width="100px">
        <el-form-item label="默认时区"><el-select v-model="taskSettings.timezone" aria-label="默认任务时区"><el-option value="Asia/Shanghai" label="Asia/Shanghai" /><el-option value="UTC" label="UTC" /><el-option value="Asia/Hong_Kong" label="Asia/Hong_Kong" /><el-option value="America/Los_Angeles" label="America/Los_Angeles" /></el-select></el-form-item>
        <el-form-item label="每日执行时间"><el-input-number v-model="taskSettings.hour" :min="0" :max="23" aria-label="默认执行小时" /><span class="form-suffix">点</span></el-form-item>
        <el-form-item label="备份保留份数"><el-input-number v-model="taskSettings.retention_count" :min="1" :max="100" aria-label="默认保留份数" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="taskSettingsOpen = false">取消</el-button><el-button type="primary" @click="saveTaskSettings">保存设置</el-button></template>
    </el-dialog>
    <el-dialog
      v-model="dialogOpen"
      :title="editing ? '编辑计划任务' : '创建计划任务'"
      class="schedule-editor-dialog"
      width="560px"
      destroy-on-close
    >
      <el-form label-position="top" @submit.prevent="save">
        <el-form-item label="任务名称" required>
          <el-input
            v-model="draft.name"
            maxlength="60"
            placeholder="例如：商城主库每日备份"
          />
        </el-form-item>
        <el-form-item label="任务类型">
          <el-select
            :model-value="draft.kind"
            class="full"
            @change="chooseKind"
          >
            <el-option value="database_backup" label="数据库自动备份" />
            <el-option value="site_backup" label="网站文件自动备份" />
            <el-option value="log_cleanup" label="网站日志轮转与清理" />
            <el-option value="admin_script" label="Shell / 网站 PHP 脚本" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="draft.kind === 'database_backup'" label="数据库引擎">
          <el-segmented
            v-model="draft.database_engine"
            :options="[{ label: 'MySQL', value: 'mysql' }, { label: 'MariaDB', value: 'mariadb' }]"
            @change="draft.target_id = $event === 'mariadb' ? readyMariaDBDatabases[0]?.id || '' : readyDatabases[0]?.id || ''"
          />
        </el-form-item>
        <el-form-item
          v-if="draft.kind !== 'admin_script'"
          :label="draft.kind !== 'database_backup' ? '目标网站' : '目标数据库'"
          required
        >
          <el-select
            v-model="draft.target_id"
            class="full"
            :placeholder="
              draft.kind !== 'database_backup'
                ? '选择已就绪的网站'
                : '选择运行中的数据库'
            "
          >
            <el-option
              v-for="db in draft.kind === 'database_backup' && draft.database_engine !== 'mariadb'
                ? readyDatabases
                : []"
              :key="db.id"
              :value="db.id"
              :label="`${serverName(db.server_id)} / ${db.name}`"
            />
            <el-option
              v-for="db in draft.kind === 'database_backup' && draft.database_engine === 'mariadb' ? readyMariaDBDatabases : []"
              :key="db.id"
              :value="db.id"
              :label="mariaDBLabel(db)"
            />
            <el-option
              v-for="site in draft.kind === 'site_backup' ||
              draft.kind === 'log_cleanup'
                ? readySites
                : []"
              :key="site.id"
              :value="site.id"
              :label="`${site.name} / ${site.domain}`"
            />
          </el-select>
          <small
            v-if="draft.kind === 'database_backup' && draft.database_engine !== 'mariadb' && !readyDatabases.length"
            class="form-help danger"
            >请先创建并启动 MySQL 实例和数据库。</small
          >
          <small
            v-if="draft.kind === 'database_backup' && draft.database_engine === 'mariadb' && !readyMariaDBDatabases.length"
            class="form-help danger"
            >请先创建并启动 MariaDB 实例和数据库。</small
          >
          <small
            v-if="
              (draft.kind === 'site_backup' || draft.kind === 'log_cleanup') &&
              !readySites.length
            "
            class="form-help danger"
            >请先创建并完成一个网站。</small
          >
        </el-form-item>
        <el-form-item
          v-if="
            draft.kind === 'database_backup' || draft.kind === 'site_backup'
          "
          label="成功后发送到远端（可选）"
        >
          <el-select
            v-model="draft.remote_id"
            class="full"
            clearable
            placeholder="只保留本地备份"
          >
            <el-option
              v-for="remote in remotes"
              :key="remote.id"
              :value="remote.id"
              :label="remote.enabled ? remote.name : `${remote.name}（已停用）`"
              :disabled="!remote.enabled"
            />
          </el-select>
          <small class="form-help"
            >本地备份及 SHA-256 核验成功后进入 WebDAV
            传输队列；远端失败不把本地备份标成失败。</small
          >
        </el-form-item>
        <template v-if="draft.kind === 'admin_script'">
          <el-form-item label="执行环境">
            <el-radio-group :model-value="draft.script_site_id ? 'php' : 'shell'" @change="draft.script_site_id = $event === 'php' ? readyPHPSites[0]?.id || '' : ''; draft.script = $event === 'php' ? 'cron.php' : '#!/bin/bash\necho &quot;计划任务运行正常&quot;\n'">
              <el-radio-button value="shell">Shell</el-radio-button>
              <el-radio-button value="php" :disabled="!readyPHPSites.length">网站 PHP</el-radio-button>
            </el-radio-group>
            <small v-if="!readyPHPSites.length" class="form-help">网站绑定 PHP 后可创建 PHP 脚本任务。</small>
          </el-form-item>
          <el-form-item v-if="draft.script_site_id" label="目标网站" required>
            <el-select v-model="draft.script_site_id" class="full">
              <el-option v-for="site in readyPHPSites" :key="site.id" :value="site.id" :label="`${site.name} / ${site.domain}`" />
            </el-select>
            <small class="form-help">当前版本：{{ scriptSite?.php_version_id?.replace('php-', 'PHP ') }}。每次运行使用该网站绑定的 PHP 版本和设置，以网站用户执行。</small>
          </el-form-item>
          <el-alert v-if="draft.script_site_id" title="填写网站公开目录内的 PHP 文件路径。可访问网络和数据库，只能写入自己的网站目录。每次运行最多一次；切换版本时已开始的任务会保持原版本或报错，请查看执行日志。" type="info" :closable="false" show-icon class="script-alert" />
          <el-alert v-else
            title="脚本以 panel-task 非登录用户运行，没有网络，只能写入 /var/lib/panel-tasks/work。每次运行最多一次；若执行中断且结果未知，系统会拒绝自动重跑。"
            type="warning"
            :closable="false"
            show-icon
            class="script-alert"
          />
          <el-form-item :label="draft.script_site_id ? 'PHP 文件路径' : 'Shell 脚本'" required>
            <el-input
              v-model="draft.script"
              :type="draft.script_site_id ? 'text' : 'textarea'"
              :rows="9"
              :maxlength="draft.script_site_id ? 1024 : 16384"
              show-word-limit
              class="script-editor"
              :placeholder="draft.script_site_id ? '例如 cron/task.php' : '#!/bin/bash'"
            />
          </el-form-item>
          <el-form-item label="超时时间">
            <el-input-number
              v-model="draft.timeout_seconds"
              :min="1"
              :max="60"
            />
            <span class="form-suffix">秒</span>
          </el-form-item>
        </template>
        <div class="form-grid">
          <el-form-item label="执行周期">
            <el-select v-model="draft.schedule_type" class="full">
              <el-option value="hourly" label="每小时" /><el-option
                value="daily"
                label="每天"
              /><el-option value="weekly" label="每周" /><el-option value="monthly" label="每月" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="draft.schedule_type === 'weekly'" label="星期">
            <el-select v-model="draft.weekday" class="full">
              <el-option
                v-for="(day, index) in weekdays"
                :key="day"
                :value="index"
                :label="day"
              />
            </el-select>
          </el-form-item>
          <el-form-item v-if="draft.schedule_type === 'monthly'" label="日期">
            <el-input-number v-model="draft.day_of_month" :min="1" :max="31" controls-position="right" aria-label="每月执行日期" /><span class="form-suffix">日</span>
          </el-form-item>
          <el-form-item v-if="draft.schedule_type !== 'hourly'" label="小时">
            <el-input-number
              v-model="draft.hour"
              :min="0"
              :max="23"
              controls-position="right"
            />
          </el-form-item>
          <el-form-item label="分钟">
            <el-input-number
              v-model="draft.minute"
              :min="0"
              :max="59"
              controls-position="right"
            />
          </el-form-item>
        </div>
        <p v-if="draft.schedule_type === 'monthly'" class="schedule-monthly-help">按所选时区每月执行一次；当月没有所选日期（如 2 月 30 日）时跳过当月。夏令时跳过的时刻顺延到当日首个有效分钟，重复时刻只执行一次。</p>
        <el-form-item label="时区">
          <el-select
            v-model="draft.timezone"
            filterable
            allow-create
            class="full"
          >
            <el-option
              value="Asia/Shanghai"
              label="Asia/Shanghai（中国标准时间）"
            />
            <el-option value="UTC" label="UTC" />
            <el-option value="America/New_York" label="America/New_York" />
            <el-option value="Europe/London" label="Europe/London" />
          </el-select>
        </el-form-item>
        <el-form-item
          v-if="draft.kind !== 'admin_script'"
          :label="
            draft.kind === 'log_cleanup' ? '日志保留天数' : '保留最近备份'
          "
        >
          <el-input-number
            v-model="draft.retention_count"
            :min="1"
            :max="100"
          />
          <span class="form-suffix">{{
            draft.kind === "log_cleanup" ? "天" : "份"
          }}</span>
          <small v-if="draft.kind !== 'log_cleanup'" class="form-help"
            >只有新的备份成功且完成 SHA-256
            核验后，才清理超出数量的旧计划备份。网站备份只归档公开文件，不把数据库称作同一时刻快照。</small
          >
          <small v-else class="form-help"
            >只轮转所选站点的固定 access/error
            日志，并删除早于保留天数的受管轮转文件。</small
          >
        </el-form-item>
        <p v-if="airy&&draft.enabled" class="schedule-next" role="status">预计下次执行 · {{previewTime||'计算中…'}}（{{draft.timezone}}）</p>
        <el-form-item label="启用状态"
          ><el-switch v-model="draft.enabled" active-text="创建后自动执行"
        /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogOpen = false">取消</el-button>
        <el-button
          type="primary"
          :loading="saving"
          :disabled="
            !draft.name.trim() ||
            !draft.target_id ||
            (draft.kind === 'admin_script' && !draft.script?.trim())
          "
          @click="save"
          >保存计划</el-button
        >
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.schedule-page {
  display: grid;
  grid-template-columns: minmax(0, 1.67fr) minmax(320px, 1fr);
  gap: 13px 12px;
}
.schedule-page > .el-alert,
.schedule-toolbar,
.schedule-summary,
.schedule-list {
  grid-column: 1 / -1;
}
.schedule-toolbar {
  display: none;
  align-items: center;
  justify-content: space-between;
  gap: 20px;
  padding: 22px 24px;
}
.schedule-summary {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}
.schedule-summary article {
  min-width: 0;
  min-height: 110px;
  padding: 14px 20px;
  display: flex;
  align-items: flex-start;
  gap: 28px;
}
.schedule-summary article > div {
  display: grid;
  min-width: 0;
  gap: 5px;
}
.schedule-summary-icon {
  width: 60px;
  height: 60px;
  display: grid;
  place-items: center;
  flex: none;
  border-radius: 11px;
  font-size: 30px;
}
.schedule-summary-symbol { display: block; width: 34px; height: 34px; background: currentColor; }
.schedule-summary-symbol.calendar { width: 40px; height: 40px; mask: url("./assets/remix/calendar-event-fill.svg") center / contain no-repeat; }
.schedule-summary-symbol.clock { width: 42px; height: 42px; mask: url("./assets/remix/time-line.svg") center / contain no-repeat; }
.schedule-summary-symbol.play { mask: url("./assets/bootstrap-icons/play-circle-fill.svg") center / contain no-repeat; }
.schedule-summary-symbol.warning { mask: url("./assets/bootstrap-icons/exclamation-circle-fill.svg") center / contain no-repeat; }
.schedule-summary-icon.green {
  background: #e4f8ed;
  color: #08ad5b;
}
.schedule-summary-icon.blue {
  background: #e7f2ff;
  color: #2387eb;
}
.schedule-summary-icon.red {
  background: #ffe9e9;
  color: #f04444;
}
.schedule-summary small,
.schedule-summary span {
  color: #6f8097;
  font-size: 14px;
}
.schedule-summary strong {
  color: #10213a;
  font-size: 30px;
  line-height: 1;
}
.schedule-toolbar h2,
.card-heading h2 {
  margin: 0;
  font-size: 18px;
}
.card-heading p {
  margin: 6px 0 0;
  color: #76837d;
  font-size: 13px;
}
.schedule-list,
.run-history {
  padding: 0;
}
.schedule-filters {
  display: flex;
  align-items: center;
  gap: 18px;
  padding: 14px 16px;
}
.schedule-filters label { display: flex; align-items: center; gap: 7px; color: #425570; font-size: 14px; white-space: nowrap; }
.schedule-filters label .el-select { width: 186px; }
.schedule-filters :deep(.el-input__wrapper), .schedule-filters :deep(.el-select__wrapper) { min-height: 38px; }
.schedule-filters :deep(.el-select__wrapper:not(.is-disabled) .el-select__caret) { color: var(--el-text-color-regular); }
.schedule-filters > .el-input { width: min(274px, 100%); }
.schedule-filters > .el-button { margin-left: auto; font-size: 14px; }
.schedule-history-page, .schedule-log-status { margin: 0 0 8px; color: var(--el-text-color-secondary); }
.run-picker-help { margin: 0 0 14px; color: #6f8097; font-size: 12px; }
.run-picker-list { display: grid; gap: 8px; max-height: 360px; overflow: auto; }
.run-picker-list button { display: grid; gap: 4px; width: 100%; padding: 12px; border: 1px solid #e4ebf2; border-radius: 6px; background: #fff; color: #10213a; text-align: left; cursor: pointer; }
.run-picker-list button:hover { border-color: #08ad5b; background: #f1fbf6; }
.run-picker-list small { color: #6f8097; }
.schedule-list .card-heading,
.run-history .card-heading {
  margin-bottom: 0;
}
.run-history .card-heading, .run-statistics .card-heading { min-height: 46px; padding: 8px 16px; }
.run-history-pages {
  display: flex;
  align-items: center;
  gap: 8px;
  color: #6f8097;
  font-size: 12px;
  white-space: nowrap;
}
.run-history-pages .el-button:not(.is-link) { height: 26px; min-height: 26px; padding: 4px 9px; }
.run-result-text {
  display: block;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.schedule-list :deep(.el-table),
.run-history :deep(.el-table) {
  width: calc(100% - 32px);
  margin: 0 16px 8px;
  padding: 0;
}
.schedule-list :deep(.el-table .cell) { font-size: 14px; line-height: 20px; }
.schedule-list :deep(.el-table__header .cell) { font-size: 13px; }
.schedule-list :deep(.schedule-name) { min-width: 0; max-width: 100%; min-height: 30px; padding: 0; border: 0; color: var(--panel-primary); font-size: 14px; font-weight: 500; }
.schedule-list :deep(.schedule-name > span) { display: block; min-width: 0; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.schedule-list :deep(.el-table__header th.el-table__cell) { height: 36px; padding-block: 0; font-weight: 500; }
.schedule-list :deep(.el-table__body td.el-table__cell) { height: 50px; padding-block: 4px; }
.schedule-list :deep(.el-checkbox) { --el-checkbox-input-width: 16px; --el-checkbox-input-height: 16px; --el-checkbox-input-border: 1px solid #b8c5d7; }
.schedule-list :deep(.el-checkbox__input.is-indeterminate .el-checkbox__inner::before) { top: 6px; }
html.dark .schedule-list :deep(.el-checkbox) { --el-checkbox-input-border: var(--el-border); }
.schedule-list .table-secondary { margin-top: 2px; }
.schedule-list .schedule-cron { font-size: 13px; letter-spacing: 1px; font-variant-numeric: tabular-nums; }
.schedule-kind-label { display: inline-flex; align-items: center; gap: 12px; white-space: nowrap; }
.schedule-kind-label .panel-icon { width: 20px; height: 20px; }
.run-history :deep(.el-table .cell) { padding-inline: 10px; font-size: 13px; line-height: 20px; }
.run-history :deep(.el-table__body td.el-table__cell) { height: 30px; padding-block: 2px; }
.run-history :deep(.el-table th.el-table__cell) { height: 32px; padding-block: 0; font-weight: 500; }
.schedule-row-actions { display: flex; justify-content: flex-end; align-items: center; gap: 13px; padding-right: 10px; white-space: nowrap; }
.schedule-row-actions :deep(.el-button) { margin: 0; min-height: 30px; padding: 0; border: 0; font-size: 14px; }
.schedule-row-actions :deep(.el-button > span) { gap: 4px; }
.schedule-row-actions :deep(.el-icon) { font-size: 12px; }
.schedule-row-actions :deep(.el-divider--vertical) { margin: 0; height: 12px; }
.run-task-name { display: inline-block; max-width: calc(100% - 34px); overflow: hidden; text-overflow: ellipsis; vertical-align: middle; }
.run-trigger { margin-left: 5px; color: #718198; font-size: 10px; white-space: nowrap; }
.run-state { display: inline-flex; align-items: center; gap: 5px; color: #718198; white-space: nowrap; }
.run-state.succeeded { color: #08a856; }
.run-state.failed { color: #e24646; }
.run-state.queued, .run-state.running { color: #c1811b; }
.run-state .el-icon { font-size: 13px; }
.schedule-batch-toolbar { display: flex; align-items: center; gap: 12px; padding: 8px 16px 12px; border-top: 1px solid #e9eef3; color: #718198; font-size: 12px; }
.schedule-last-success { color: #08a856 !important; }
.schedule-last-danger { color: #e24646 !important; }
.schedule-last-warning { color: #b47a15 !important; }
.schedule-last-info { color: var(--el-text-color-secondary) !important; }
.schedule-list .schedule-last-result, .schedule-card .schedule-last-result { display: flex; align-items: center; gap: 5px; font-size: 13px; }
.schedule-card .schedule-last-result { justify-content: flex-end; }
.schedule-last-result .el-icon { font-size: 13px; flex: none; }
.schedule-enabled-state { display: inline-flex; align-items: center; gap: 8px; white-space: nowrap; }
.schedule-next-hint { font-size: 13px; }
.run-statistics {
  min-width: 0;
  container-type: inline-size;
}
.run-statistics .card-heading { min-height: 44px; padding: 6px 20px; flex-wrap: wrap; gap: 8px; }
.run-statistics :deep(.el-segmented) {
  --el-segmented-item-selected-color: var(--el-text-color-primary);
  --el-segmented-item-selected-bg-color: var(--el-bg-color);
  width: 228px;
  max-width: 100%;
  font-size: 13px;
}
.run-statistics :deep(.el-segmented__item-selected) { box-shadow: 0 1px 4px rgb(20 35 61 / 12%); }
.run-statistics :deep(.el-segmented__item-selected.is-focus-visible::before) { outline-color: var(--el-color-primary); }
.statistics-heading-title { display: flex; align-items: center; gap: 8px; }
.statistics-heading-title small { color: var(--el-text-color-secondary); font-size: 11px; white-space: nowrap; }
.run-statistics-body {
  min-height: 210px;
  padding: 20px 22px;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 55px;
}
.statistics-ring { position: relative; width: 150px; height: 150px; flex-shrink: 0; }
.statistics-ring-base, .statistics-ring-part, .statistics-ring-value { position: absolute; inset: 0; }
.statistics-ring-part :deep(.el-progress-circle__track) { stroke: transparent; }
.statistics-ring-value { display: grid; align-content: center; justify-items: center; gap: 4px; }
.statistics-ring-value strong { font-size: 24px; color: #10213a; }
.statistics-ring-value small { font-size: 12px; color: #77889d; }
.statistics-read-error { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 0 20px 14px; color: var(--el-color-danger); font-size: 12px; }
.statistics-range-caption { margin: 0; padding: 8px 16px 0; color: var(--el-text-color-secondary); font-size: 12px; overflow-wrap: anywhere; }
.statistics-range-help { color: var(--el-text-color-secondary); margin: 0 0 16px; font-size: 13px; line-height: 1.7; }
.statistics-date-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.statistics-date-fields :deep(.el-date-editor.el-input) { width: 100%; }
.run-statistics-body > div:last-child {
  display: grid;
  gap: 14px;
  min-width: 220px;
}
.run-statistics-body span {
  display: grid;
  grid-template-columns: 10px 1fr 42px 60px;
  gap: 8px;
  align-items: center;
  color: #52647e;
  font-size: 14px;
}
.run-statistics-body b { text-align: right; font-weight: 400; font-variant-numeric: tabular-nums; }
.run-statistics-body em { text-align: right; font-style: normal; color: var(--el-text-color-secondary); font-size: 13px; }
@container (max-width: 485px) {
  .run-statistics-body { flex-direction: column; gap: 20px; }
  .run-statistics-body > div:last-child { width: 220px; min-width: 0; max-width: 100%; transform: none; }
}
@media (max-width: 600px) {
  .statistics-date-fields { grid-template-columns: minmax(0, 1fr); gap: 0; }
}
.run-statistics-body i {
  width: 10px;
  height: 10px;
  border-radius: 50%;
}
.run-statistics-body i.success {
  background: #08ad5b;
}
.run-statistics-body i.failed {
  background: #f04444;
}
.run-statistics-body i.skipped {
  background: #99a6b6;
}
.full {
  width: 100%;
}
.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 14px;
}
.form-help {
  display: block;
  width: 100%;
  margin-top: 7px;
  color: #7b8982;
  font-size: 12px;
  line-height: 1.55;
}
.form-help.danger {
  color: #b84242;
}
.script-alert {
  margin-bottom: 18px;
}
.script-editor :deep(textarea) {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  line-height: 1.6;
}
.run-error {
  color: #b84242;
}
.form-suffix {
  margin-left: 8px;
  color: #66756e;
}
.schedule-cards,
.run-cards,
.schedule-log-cards,
.log-inspection-cards {
  display: none;
}
.log-continuation {
  margin-top: 12px;
}
.log-continuation :deep(.el-checkbox) {
  height: auto;
  min-height: 32px;
  max-width: 100%;
  white-space: normal;
  align-items: flex-start;
}
.log-continuation :deep(.el-checkbox__label) {
  line-height: 1.45;
  white-space: normal;
}
.schedule-card,
.run-card {
  min-width: 0;
  border: 1px solid #e3eae6;
  border-radius: 12px;
  padding: 16px;
  background: #fff;
}
.schedule-card-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}
.schedule-card-head strong,
.schedule-card-head small {
  display: block;
  overflow-wrap: anywhere;
}
.schedule-card-head > div { min-width: 0; }
.schedule-card-head > .el-checkbox { flex: none; }
.schedule-card-head > .el-switch { flex: 0 0 40px; }
.schedule-card-head > div:not(.el-switch) { flex: 1; }
.schedule-card-head small {
  margin-top: 5px;
  color: #7a8781;
}
.schedule-card dl {
  margin: 14px 0;
  padding: 12px 0;
  border-block: 1px solid #edf1ef;
}
.schedule-card dl div {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  padding: 4px 0;
}
.schedule-card dt {
  color: #84918b;
}
.schedule-card dd {
  margin: 0;
  text-align: right;
}
.schedule-card-actions {
  display: flex;
  flex-wrap: wrap;
}
.run-card > div {
  display: flex;
  justify-content: space-between;
  gap: 12px;
}
.run-card > div > strong { min-width: 0; overflow-wrap: anywhere; }
.run-card > div > .el-tag { flex-shrink: 0; }
.run-card p {
  margin: 9px 0 5px;
  color: #738079;
  font-size: 12px;
}
.run-card small {
  display: block;
  line-height: 1.5;
  overflow-wrap: anywhere;
  white-space: pre-wrap;
}
@media (min-width: 761px) {
  .schedule-list {
    min-height: 370px;
    display: flex;
    flex-direction: column;
  }
  .schedule-batch-toolbar {
    margin-top: auto;
  }
  .run-statistics-body {
    min-height: 160px;
  }
}
@media (max-width: 760px) {
  .schedule-page {
    grid-template-columns: minmax(0, 1fr);
  }
  .schedule-page > * {
    grid-column: 1;
    min-width: 0;
  }
  .schedule-summary {
    grid-template-columns: 1fr 1fr;
  }
  .schedule-summary article { padding: 12px; gap: 10px; }
  .schedule-summary-icon { width: 40px; height: 40px; flex: 0 0 40px; }
  .schedule-summary-symbol { width: 26px; height: 26px; }
  .schedule-summary-symbol:is(.calendar, .clock) { width: 32px; height: 32px; }
  .schedule-summary article > div { gap: 4px; }
  .schedule-summary article > div > :is(small,span) { font-size: 12px; line-height: 18px; overflow-wrap: anywhere; }
  .schedule-summary strong { font-size: 26px; }
  .schedule-toolbar {
    align-items: stretch;
    flex-direction: column;
    padding: 18px;
  }
  .schedule-list,
  .run-history {
    padding: 18px;
  }
  .schedule-filters { flex-wrap: wrap; padding: 0 0 14px; }
  .schedule-filters label { width: 100%; justify-content: space-between; }
  .schedule-filters label .el-select { width: 60%; }
  .schedule-filters > .el-input { width: 100%; margin-left: 0; }
  .schedule-filters > .el-button { margin-left: 0; }
  .schedule-list :deep(.el-table),
  .run-history :deep(.el-table) {
    display: none;
  }
  .schedule-cards,
  .run-cards {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    min-width: 0;
    gap: 12px;
  }
  .schedule-log-table,
  .log-inspection-table {
    display: none;
  }
  .schedule-log-cards,
  .log-inspection-cards {
    display: grid;
    gap: 10px;
    max-height: 44vh;
    overflow-y: auto;
  }
  .schedule-log-cards .run-card {
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .schedule-log-cards .run-card :deep(.el-button) {
    display: flex;
    min-height: 36px;
    padding: 6px 0;
    margin-top: 6px;
  }
  .log-inspection-file {
    display: grid;
    grid-template-columns: 5em minmax(0, 1fr);
    gap: 6px 12px;
    padding: 12px;
    margin: 0;
    border: 1px solid #e3eae6;
    border-radius: 8px;
  }
  .log-inspection-file dd {
    margin: 0;
    overflow-wrap: anywhere;
  }
  .log-continuation :deep(.el-button) {
    min-height: 44px;
    max-width: 100%;
    margin-top: 6px;
  }
  .form-grid {
    grid-template-columns: 1fr;
  }
  :deep(.el-dialog) {
    width: calc(100vw - 24px) !important;
  }
  :deep(.el-dialog:not(.schedule-editor-dialog)) {
    margin-top: 4vh;
  }
}
.schedule-monthly-help { margin: 0 0 16px; color: var(--panel-muted); font-size: 13px; line-height: 1.6; }
</style>
