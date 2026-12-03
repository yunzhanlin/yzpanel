<script setup lang="ts">
import { formatPanelDateTime } from "./panelTime";
import { apiURL } from "./panelBase";
import { backupStoredObjects, backupRestoreDescription, confirmMySQLRestore, type MySQLRestoreBackup } from "./mysqlRestorePrompt";
import { summarizeStorage, type StorageRow } from "./databaseStorage";
import { inventoryReadStatus, combinedInventoryStatus, inventoryCount, inventoryEmptyText } from "./databaseReadState";
import { databaseServiceView } from "./databaseServiceState";
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { ArrowDown, Back, Delete, Refresh, Search } from "@element-plus/icons-vue";
import mysqlLogo from "./assets/devicon/mysql-original.svg";
import redisLogo from "./assets/devicon/redis-original.svg";
import DatabaseImportManager from "./DatabaseImportManager.vue";
import DatabaseAccountManager from "./DatabaseAccountManager.vue";
import DatabaseLifecycleDialog from "./DatabaseLifecycleDialog.vue";
import DatabaseBulkBackup from "./DatabaseBulkBackup.vue";
import DatabaseCreateRequests from "./DatabaseCreateRequests.vue";
import type { DatabaseCreatePayload } from "./databaseCreateRequest";
import type { BackupBatchTarget } from "./databaseBackupBatch";
const emit = defineEmits<{ showjobs: [] }>();
interface Server {
  id: string;
  name: string;
  release_id: string;
  port: number;
  status: string;
  created_at: string;
}
interface Database {
  revision: number;
  id: string;
  server_id: string;
  name: string;
  username: string;
  status: string;
  created_at: string;
  engine?: "mysql" | "redis";
  redis_index?: number;
  redis_keys?: number;
}
interface RedisInstance { id: string; name: string; status: string; created_at: string; clients?: number; used_memory?: number; logical_dbs?: { index: number; keys: number }[] }
interface ConnectionSample { at: number; mysql: number | null; redis: number | null }
interface BackupJob { id: string; kind: string; state: string; database_name?: string; site_name?: string; backup_bytes?: number; error?: string; created_at: string; updated_at: string }
type Backup = MySQLRestoreBackup;

interface Actual {
  id: string;
  service_state: string;
  release_id: string;
  port: number;
  authenticated?: boolean;
  inspection_deferred?: boolean;
  expected_version?: string;
  version?: string;
  socket: string;
  data_dir: string;
  system_user: string;
}
interface Metric {
  server_id: string;
  name: string;
  bytes: number;
  charset: string;
}
interface Data {
  servers: Server[];
  databases: Database[];
  backups: Backup[];
  actual: { servers: Actual[] };
  mysql_migration_targets?: Record<string, string[]>;
}
const props = defineProps<{
  actor: string;
  csrf: string;
  api: <T>(path: string, method?: string, body?: unknown, key?: string) => Promise<T>;
  installed: { id: string; family: string; version: string; status: string }[];
  onJob: (id: string) => Promise<void>;
  openRedis: (instanceID?: string, db?: number) => void;
}>();
const openRedis = (instanceID?: string, db?: number) => props.openRedis(instanceID, db);
const createRequests = ref<InstanceType<typeof DatabaseCreateRequests>>();
const creating = computed(() => !!createRequests.value?.busy);
const data = ref<Data>({
    servers: [],
    databases: [],
    backups: [],
    actual: { servers: [] },
  }),
  error = ref(""),
  submitting = ref(false);
const redisInstances = ref<RedisInstance[]>([]);
const databaseMetrics = ref<Metric[]>([]);
const databaseInventoryReady = ref(false);
const databaseReadSettled = ref(false), redisReadSettled = ref(false);
const mysqlLoading = ref(false), redisLoading = ref(false);
const mysqlReadStatus = computed(() => inventoryReadStatus(databaseInventoryReady.value, databaseReadSettled.value, mysqlLoading.value));
const redisReadStatus = computed(() => inventoryReadStatus(redisStorageReady.value, redisReadSettled.value, redisLoading.value));
const totalReadStatus = computed(() => combinedInventoryStatus([mysqlReadStatus.value, redisReadStatus.value]));
const listReadStatus = computed(() => databaseScope.value === "trash" || databaseType.value === "mysql" ? mysqlReadStatus.value : databaseType.value === "redis" ? redisReadStatus.value : totalReadStatus.value);
const inventoryNote = (status: ReturnType<typeof inventoryReadStatus>, source = "数据库列表") => inventoryEmptyText(status, source, "");
const databaseEmptyText = computed(() => inventoryEmptyText(
  listReadStatus.value,
  "数据库列表",
  databaseSearch.value.trim() || databaseType.value !== "all" || databaseHealth.value !== "all"
    ? "没有符合筛选条件的数据库"
    : databaseScope.value === "trash" ? "数据库回收站为空" : "暂无应用数据库",
));
const backupEmptyText = computed(() => inventoryEmptyText(mysqlReadStatus.value, "数据库备份", "尚未创建备份"));
const metricsReady = ref(false);
const redisStorageReady = ref(false);
const backupJobs = ref<BackupJob[]>([]);
const backupJobsReady = ref(false);
const backupJobsReadSettled = ref(false);
const backupJobsLoading = ref(false);
const backupJobsReadStatus = computed(() => inventoryReadStatus(backupJobsReady.value, backupJobsReadSettled.value, backupJobsLoading.value));
const backupJobsOpen = ref(false);
const storageDetailsOpen = ref(false);
const recentBackupJobs = computed(() => backupJobs.value.slice(0, 5));
const backupJobLabel = (state: string) => ({ succeeded: "备份成功", failed: "备份失败", needs_attention: "待核对", queued: "排队中", running: "执行中" })[state] || state;
async function openBackupJob(job: BackupJob) {
  backupJobsOpen.value = false;
  await props.onJob(job.id);
}
let metricsLoadedAt = 0;
let metricsScope = "";
let connectionsLoadedAt = 0;
let connectionsScope = "";
let connectionHistoryLoadedAt = 0;
const mysqlConnections = ref<{ server_id: string; clients: number }[]>([]);
const mysqlConnectionsReady = ref(false);
const redisConnectionsReady = ref(false);
const connectionSamples = ref<ConnectionSample[]>([]);
const connectionWindowLength = 24 * 60 * 60 * 1000;
const connectionWindowEnd = ref(Date.now());
const connectionWindowStart = computed(() => connectionWindowEnd.value - connectionWindowLength);
const connectionHistoryReady = ref(false);
const connectionHistoryLoading = ref(false);
const connectionHistorySettled = ref(false);
const connectionHistoryText = computed(() => {
  if (connectionHistoryLoading.value || !connectionHistorySettled.value)
    return connectionSamples.value.length ? "更新采样中" : "读取采样中";
  if (!connectionHistoryReady.value)
    return connectionSamples.value.length ? "更新失败 · 上次采样" : "历史暂不可用";
  return connectionSamples.value.length ? `${connectionSamples.value.length} 次采样` : "暂无历史采样";
});
const selectedConnectionAt = ref<number | null>(null);
const connectionHoverIndex = computed(() => {
  const index = connectionSamples.value.findIndex((sample) => sample.at === selectedConnectionAt.value);
  return index < 0 ? null : index;
});
const hoveredConnection = computed(() => connectionHoverIndex.value === null ? null : connectionSamples.value[connectionHoverIndex.value]);
function selectConnection(index: number) {
  selectedConnectionAt.value = connectionSamples.value[index]?.at ?? null;
}
const currentMySQLConnections = computed(() => mysqlConnections.value.reduce((sum, item) => sum + item.clients, 0));
const currentRedisConnections = computed(() => redisInstances.value.filter((item) => item.status === "running").reduce((sum, item) => sum + (item.clients || 0), 0));
const mysqlStorage = computed(() => summarizeStorage(storageRows.value.filter((row) => row.engine === "mysql"), databaseInventoryReady.value));
const redisStorage = computed(() => summarizeStorage(storageRows.value.filter((row) => row.engine === "redis"), redisStorageReady.value));
const storageSummary = computed(() => summarizeStorage(storageRows.value, databaseInventoryReady.value && redisStorageReady.value));
const databaseUsedBytes = computed(() => storageSummary.value.bytes);
const mysqlUsedPercent = computed(() => databaseUsedBytes.value ? Math.round((mysqlStorage.value.bytes || 0) / databaseUsedBytes.value * 100) : 0);
const storageLabel = computed(() => storageSummary.value.complete ? "已统计用量" : storageSummary.value.measured ? "部分已统计" : "暂不可统计");
const storageSize = (bytes: number | null) => bytes === null ? "—" : backupSize(bytes);
const engineStorageSize = (summary: ReturnType<typeof summarizeStorage>) => storageSize(summary.bytes) + (summary.bytes !== null && !summary.complete ? "（部分）" : "");
const connectionMax = computed(() => {
  const peak = Math.max(4, ...connectionSamples.value.flatMap(item => [item.mysql ?? 0, item.redis ?? 0]));
  const perTick = Math.ceil(peak / 4);
  const unit = 10 ** Math.floor(Math.log10(perTick));
  return Math.ceil(perTick / unit) * unit * 4;
});
const connectionTicks = computed(() => Array.from({ length: 7 }, (_, index) =>
  formatPanelDateTime(connectionWindowStart.value + index * connectionWindowLength / 6,
    { hour: "2-digit", minute: "2-digit" }),
));
const connectionX = (index: number) => Math.max(0, Math.min(100,
  (connectionSamples.value[index].at - connectionWindowStart.value) / connectionWindowLength * 100,
));
function connectionSeries(kind: "mysql" | "redis") {
  const segments: { points: string; area: string | null; x: number; y: number }[] = [];
  let current: { x: number; y: number }[] = [];
  let previousAt: number | undefined;
  const flush = () => {
    if (!current.length) return;
    const { x, y } = current[0];
    const points = current.map(point => `${point.x},${point.y}`).join(" ");
    const lastX = current[current.length - 1].x;
    segments.push({ points, area: current.length > 1 ? `${x},100 ${points} ${lastX},100` : null, x, y });
    current = [];
  };
  connectionSamples.value.forEach((item, index) => {
    const value = item[kind];
    if (value === null || (previousAt !== undefined && (item.at <= previousAt || item.at - previousAt > 90_000))) flush();
    if (value !== null) current.push({
      x: connectionX(index),
      y: 100 - value / connectionMax.value * 100,
    });
    previousAt = item.at;
  });
  flush();
  return segments;
}
const connectionPlots = computed(() => (["mysql", "redis"] as const).map(kind => ({
  kind,
  segments: connectionSeries(kind),
})));
function connectionHover(event: PointerEvent) {
  if (!connectionSamples.value.length) return;
  const rect = (event.currentTarget as SVGElement).getBoundingClientRect();
  const at = connectionWindowStart.value + Math.max(0, Math.min(1, (event.clientX - rect.left) / rect.width)) * connectionWindowLength;
  selectConnection(connectionSamples.value.reduce((best, item, index) =>
    Math.abs(item.at - at) < Math.abs(connectionSamples.value[best].at - at) ? index : best, 0));
}
function connectionKey(event: KeyboardEvent) {
  if (!connectionSamples.value.length) return;
  if (!["ArrowLeft", "ArrowRight", "Home", "End", "Escape"].includes(event.key)) return;
  event.preventDefault();
  const last = connectionSamples.value.length - 1;
  if (event.key === "Escape") selectedConnectionAt.value = null;
  else if (event.key === "Home") selectConnection(0);
  else if (event.key === "End") selectConnection(last);
  else selectConnection(Math.max(0, Math.min(last, (connectionHoverIndex.value ?? last) + (event.key === "ArrowLeft" ? -1 : 1))));
}
const metricFor = (db: Database) => databaseInventoryReady.value && metricsReady.value && db.status === "ready" && running(db.server_id)
  ? databaseMetrics.value.find((metric) => metric.server_id === db.server_id && metric.name === db.name && Number.isFinite(metric.bytes) && metric.bytes >= 0)
  : undefined;
const databaseSearch = ref("");
const databaseType = ref("all");
const databaseHealth = ref("all");
const selectedDatabases = ref<Database[]>([]);
const bulkAction = ref("backup");
const bulkBackup = ref<InstanceType<typeof DatabaseBulkBackup>>();
const toBulkBackupTarget = (db: Database): BackupBatchTarget => ({id:db.id,server_id:db.server_id,name:db.name,revision:db.revision});
const bulkSelection = computed(()=>selectedDatabases.value.filter(db=>db.engine!=='redis').map(toBulkBackupTarget));
const bulkEligible = computed(()=>databaseInventoryReady.value?data.value.databases.filter(db=>db.status==='ready' && running(db.server_id)).map(toBulkBackupTarget):[]);
const canSelectBackup = (db: Database) => db.engine !== 'redis' && db.status === 'ready' && running(db.server_id) && !bulkBackup.value?.busy;
function selectMobileBackup(db: Database, checked: boolean) {
  if (checked && !canSelectBackup(db)) return;
  databaseTable.value?.toggleRowSelection(db, checked);
}
function bulkPrepared(){selectedDatabases.value=[];databaseTable.value?.clearSelection();}
const instanceOpen = ref(false),
  databaseOpen = ref(false),
  credentialsOpen = ref(false),
  credentials = ref<Record<string, string>>({});
const instance = ref({ name: "", release_id: "", port: 13306 }),
  database = ref({ server_id: "", name: "" });
const migrationOpen = ref(false),
  migrationSource = ref<Database | null>(null),
  migrationTarget = ref(""),
  migrationConfirm = ref("");
function reviewedMigrationTargets(db: Database): string[] {
  const source = data.value.servers.find((s) => s.id === db.server_id);
  if (!source) return [];
  return data.value.mysql_migration_targets?.[source.release_id] ?? [];
}
function availableMigrationTargets(db: Database): Server[] {
  const releases = reviewedMigrationTargets(db);
  return data.value.servers.filter((server) =>
    server.id !== db.server_id &&
    releases.includes(server.release_id) &&
    running(server.id) &&
    !data.value.databases.some((d) => d.server_id === server.id && d.name === db.name),
  );
}
const migrationTargets = computed(() =>
  migrationSource.value ? availableMigrationTargets(migrationSource.value) : [],
);
const migrationReady = computed(() =>
  !!migrationSource.value &&
  databaseInventoryReady.value &&
  data.value.databases.some((db) => db.id === migrationSource.value?.id && db.status === "ready") &&
  running(migrationSource.value.server_id) &&
  migrationTargets.value.some((target) => target.id === migrationTarget.value) &&
  migrationConfirm.value === migrationSource.value.name,
);
function openMigration(db: Database) {
  if (!databaseInventoryReady.value || db.status !== "ready" || !running(db.server_id) ||
      reviewedMigrationTargets(db).length === 0) return;
  migrationSource.value = db;
  migrationTarget.value = "";
  migrationConfirm.value = "";
  migrationOpen.value = true;
}
async function migrate() {
  if (!migrationSource.value || !migrationReady.value || submitting.value) return;
  const ok = await submit(
    `/databases/items/${migrationSource.value.id}/migrate`,
    {
      target_id: migrationTarget.value,
      confirm_name: migrationConfirm.value,
    },
  );
  if (ok) migrationOpen.value = false;
}
const mysqlVersions = computed(() =>
  props.installed.filter(
    (x) => x.family === "mysql" && x.status === "installed",
  ),
);
const importManager = ref<InstanceType<typeof DatabaseImportManager>>();
const accountManager = ref<InstanceType<typeof DatabaseAccountManager>>();
const lifecycle = ref<InstanceType<typeof DatabaseLifecycleDialog>>(),
  databaseScope = ref("active");
watch(databaseScope, () => {
  databasePage.value = 1;
});
watch([databaseSearch, databaseType, databaseHealth], () => { databasePage.value = 1; bulkPrepared(); });
function setDatabaseScope(scope: "active" | "trash") {
  databaseScope.value = scope;
  databaseType.value = "all"; databaseHealth.value = "all"; databaseSearch.value = "";
  bulkPrepared(); databasePage.value = 1;
}
async function lifecycleChanged(scope: string) {
  setDatabaseScope(scope === "trash" ? "trash" : "active");
  await refresh(true);
}
async function databaseJob(db: Database) {
  try {
    const j = await props.api<{ job_id: string }>(
      `/databases/items/${db.id}/latest-job`,
    );
    await props.onJob(j.job_id);
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}
const databaseStatus = (status: string) =>
  ({
    ready: "运行中",
    stopped: "已停止",
    creating: "创建中",
    importing: "导入中",
    migrating: "迁移中",
    needs_attention: "待核对",
    quarantined: "已回收",
    updating: "操作中",
    failed: "异常",
  })[status] || status;

function databaseStatusType(status: string) {
  if (status === "ready") return "success";
  if (status === "failed" || status === "needs_attention") return "danger";
  if (status === "stopped") return "warning";
  if (databaseOperationStates.includes(status)) return "primary";
  return "info";
}

function backupSize(value: number) {
  const units = ["B", "KiB", "MiB", "GiB"];
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index++;
  }
  return value.toFixed(index ? 1 : 0) + " " + units[index];
}
const backupPage = ref(1),
  databasePage = ref(1);
const databasePageSize = ref(10);
const narrowDatabaseLayout = window.matchMedia("(max-width: 680px)");
const databaseRowMenusVisible = ref(!narrowDatabaseLayout.matches);
function updateDatabaseRowMenus(layout: MediaQueryListEvent) {
  databaseRowMenusVisible.value = !layout.matches;
}
watch(databasePageSize, () => { databasePage.value = 1; });
const databaseTable = ref<{ setScrollTop: (top: number) => void; clearSelection: () => void; toggleRowSelection: (row: Database, selected: boolean) => void }>();
const databaseItemsSection = ref<HTMLElement>();
watch([databasePage, databasePageSize, databaseScope, databaseSearch, databaseType, databaseHealth], async () => {
  await nextTick();
  databaseTable.value?.setScrollTop(0);
});
watch([databasePage, databasePageSize], async () => {
  await nextTick();
  if (narrowDatabaseLayout.matches) {
    databaseItemsSection.value?.scrollIntoView({ block: "start", behavior: "instant" });
  }
});
const redisDatabases = computed<Database[]>(() => redisInstances.value.flatMap((instance) => (instance.logical_dbs || [{ index: 0, keys: 0 }]).map((logical) => ({
  id: `redis-${instance.id}-${logical.index}`, server_id: instance.id, name: `${instance.name} / db${logical.index}`,
  username: "—", status: instance.status === "running" ? "ready" : instance.status, created_at: instance.created_at,
  revision: 0, engine: "redis", redis_index: logical.index, redis_keys: logical.keys,
}))));
const totalDatabaseCount = computed(() => activeDatabases.value.length + redisDatabases.value.length);
const healthyDatabaseCount = computed(() => activeDatabases.value.filter((db) => databaseState(db) === "ready").length + redisDatabases.value.filter((db) => databaseState(db) === "ready").length);
const databaseOperationStates = ["creating", "importing", "migrating", "updating"];
function matchesDatabaseHealth(db: Database) {
  if (databaseHealth.value === "all") return true;
  const state = databaseState(db);
  if (databaseHealth.value === "working") return databaseOperationStates.includes(state);
  if (databaseHealth.value === "attention") return !["ready", "stopped", "quarantined", ...databaseOperationStates].includes(state);
  return state === databaseHealth.value;
}
const filteredDatabases = computed(() =>
  [...(databaseInventoryReady.value ? data.value.databases : []), ...(databaseScope.value === "trash" || !redisStorageReady.value ? [] : redisDatabases.value)].filter((d) =>
    (databaseScope.value === "trash" ? d.status === "quarantined" : d.status !== "quarantined") &&
    (databaseType.value === "all" || databaseType.value === (d.engine || "mysql")) &&
    matchesDatabaseHealth(d) &&
    `${d.name} ${d.username} ${sourceName(d)}`.toLowerCase().includes(databaseSearch.value.trim().toLowerCase()),
  ),
);
const visibleDatabases = computed(() =>
  filteredDatabases.value
    .slice()
    .reverse()
    .slice((databasePage.value - 1) * databasePageSize.value, databasePage.value * databasePageSize.value),
);
// Polling replaces row objects. Keep the same visible identities selected, but
// clear on navigation or an inventory change so hidden rows are never submitted.
watch([databasePage, databasePageSize, () => visibleDatabases.value.map(db => db.id).join(",")], bulkPrepared);
const visibleBackups = computed(() =>
  databaseInventoryReady.value ? data.value.backups.slice((backupPage.value - 1) * 5, backupPage.value * 5) : [],
);
const actual = (id: string) =>
  data.value.actual.servers.find((s) => s.id === id);
const serverName = (id: string) =>
  data.value.servers.find((s) => s.id === id)?.name || id;
const sourceName = (db: Database) => db.engine === "redis" ? redisInstances.value.find((item) => item.id === db.server_id)?.name || db.server_id : serverName(db.server_id);
const dbName = (id: string) =>
  data.value.databases.find((s) => s.id === id)?.name || id;
const storageRows = computed<StorageRow[]>(() => [
  ...activeDatabases.value.map((db) => ({
    id: `mysql-${db.server_id}-${db.name}`,
    name: db.name,
    source: `MySQL · ${serverName(db.server_id)}`,
    engine: "mysql" as const,
    bytes: metricFor(db)?.bytes ?? null,
    reason: databaseState(db) === "stopped" ? "实例已停止" : databaseState(db) !== "ready" ? databaseStatus(databaseState(db)) : "容量暂不可读取",
  })),
  ...redisInstances.value.map((instance) => ({
    id: `redis-${instance.id}`,
    name: instance.name,
    source: "Redis 实例",
    engine: "redis" as const,
    bytes: redisStorageReady.value && instance.status === "running" && typeof instance.used_memory === "number" && Number.isFinite(instance.used_memory) && instance.used_memory >= 0 ? instance.used_memory : null,
    reason: instance.status === "stopped" ? "实例已停止" : "容量暂不可读取",
  })),
].sort((a, b) => (b.bytes ?? -1) - (a.bytes ?? -1)));
const latestBackup = (id: string) =>
  data.value.backups.filter((backup) => backup.database_id === id).reduce((latest, backup) => !latest || backup.created_at > latest ? backup.created_at : latest, "");
const activeDatabases = computed(() => data.value.databases.filter((db) => db.status !== "quarantined"));
const serviceView = (server: Server) => databaseServiceView(server, actual(server.id), databaseInventoryReady.value);
// An observed service does not silently replace the saved control intent.
const running = (id: string) => {
  const server = data.value.servers.find((s) => s.id === id);
  return !!server && serviceView(server).state === "running";
};
const stopped = (id: string) => {
  const server = data.value.servers.find((s) => s.id === id);
  return !!server && serviceView(server).state === "stopped";
};
const attentionInstanceCount = computed(() => data.value.servers.filter(
  (s) => s.status !== "creating" && !running(s.id) && !stopped(s.id),
).length + redisInstances.value.filter((instance) => !["running", "stopped", "creating"].includes(instance.status)).length);
const databaseState = (db: Database) => {
  if (db.status !== "ready" || db.engine === "redis") return db.status;
  if (running(db.server_id)) return "ready";
  return stopped(db.server_id) ? "stopped" : "needs_attention";
};
let timer: ReturnType<typeof setInterval>;
let disposed = false;

// Each source has its own in-flight request. An explicit refresh during a request
// coalesces with other explicit refreshes and reads again after the old response.
function databaseReader(read: (force: boolean) => Promise<void>) {
  let active: Promise<void> | undefined;
  let queued: Promise<void> | undefined;

  function run(force: boolean): Promise<void> {
    active = read(force).finally(() => { active = undefined; });
    return active;
  }

  return (force: boolean): Promise<void> => {
    if (disposed) return Promise.resolve();
    if (queued) return queued;
    if (!active) return run(force);
    if (!force) return active;

    queued = active.then(() => {
      queued = undefined;
      if (!disposed) return run(true);
    });
    return queued;
  };
}

const readBackupJobs = databaseReader(async () => {
  backupJobsLoading.value = true;
  try {
    backupJobs.value = await props.api<BackupJob[]>("/databases/backup-jobs");
    backupJobsReady.value = true;
  } catch {
    backupJobs.value = [];
    backupJobsReady.value = false;
  } finally {
    backupJobsLoading.value = false;
    backupJobsReadSettled.value = true;
  }
});

const readRedis = databaseReader(async () => {
  redisLoading.value = true;
  try {
    redisInstances.value = (await props.api<{ instances: RedisInstance[] }>("/redis/instances")).instances;
    redisStorageReady.value = true;
    redisConnectionsReady.value = !redisInstances.value.some((item) => item.status === "needs_attention");
  } catch {
    redisInstances.value = [];
    redisStorageReady.value = false;
    redisConnectionsReady.value = false;
  } finally {
    redisLoading.value = false;
    redisReadSettled.value = true;
  }
});

const readConnectionHistory = databaseReader(async (force) => {
  if (!force && Date.now() - connectionHistoryLoadedAt <= 55_000) return;
  connectionHistoryLoadedAt = Date.now();
  connectionHistoryLoading.value = true;
  try {
    const history = await props.api<{ samples: { sampled_at: number; mysql: number | null; redis: number | null }[] }>("/databases/connections/history");
    connectionWindowEnd.value = Date.now();
    connectionSamples.value = history.samples.map((item) => ({ at: item.sampled_at * 1000, mysql: item.mysql, redis: item.redis }));
    if (connectionHoverIndex.value === null) selectedConnectionAt.value = null;
    connectionHistoryReady.value = true;
  } catch {
    connectionHistoryReady.value = false;
  } finally {
    connectionHistoryLoading.value = false;
    connectionHistorySettled.value = true;
  }
});

async function readMySQLMetrics(scope: string, force: boolean) {
  if (!force && scope === metricsScope && metricsReady.value && Date.now() - metricsLoadedAt <= 60_000) return;
  if (scope !== metricsScope) {
    metricsReady.value = false;
    databaseMetrics.value = [];
  }
  try {
    databaseMetrics.value = (await props.api<{ metrics: Metric[] }>("/databases/metrics")).metrics;
    metricsReady.value = true;
    metricsScope = scope;
    metricsLoadedAt = Date.now();
  } catch {
    metricsReady.value = false;
    databaseMetrics.value = [];
  }
}

async function readMySQLConnections(scope: string, force: boolean) {
  if (!force && scope === connectionsScope && Date.now() - connectionsLoadedAt <= 14_000) return;
  if (scope !== connectionsScope) {
    mysqlConnectionsReady.value = false;
    mysqlConnections.value = [];
  }
  connectionsScope = scope;
  connectionsLoadedAt = Date.now();
  try {
    const result = await props.api<{ connections: { server_id: string; clients: number }[] }>("/databases/connections");
    mysqlConnections.value = result.connections;
    const runningServers = data.value.servers.filter((server) => server.status === "running");
    mysqlConnectionsReady.value = data.value.servers.every((server) => server.status === "running" || server.status === "stopped") &&
      runningServers.length === result.connections.length && result.connections.every((item) => runningServers.some((server) => server.id === item.server_id));
  } catch {
    mysqlConnections.value = [];
    mysqlConnectionsReady.value = false;
  }
}

const readMySQL = databaseReader(async (force) => {
  mysqlLoading.value = true;
  try {
    data.value = await props.api<Data>("/databases");
    databaseInventoryReady.value = true;
    error.value = "";
  } catch (e) {
    databaseInventoryReady.value = false;
    mysqlConnectionsReady.value = false;
    connectionsLoadedAt = 0;
    metricsReady.value = false;
    error.value = (e as Error).message;
    return;
  } finally {
    mysqlLoading.value = false;
    databaseReadSettled.value = true;
  }

  if (disposed) return;
  const serverScope = data.value.servers.map((server) => [server.id, server.status, server.release_id, server.port, running(server.id)]);
  const scope = JSON.stringify({
    databases: data.value.databases.map((db) => [db.id, db.server_id, db.name, db.status, db.revision]),
    servers: serverScope,
  });
  const currentConnectionsScope = JSON.stringify(serverScope);
  if (currentConnectionsScope !== connectionsScope) mysqlConnectionsReady.value = false;
  await readMySQLMetrics(scope, force);
  if (!disposed) await readMySQLConnections(currentConnectionsScope, force);
});

async function refresh(force = false) {
  await Promise.all([
    readConnectionHistory(force),
    readBackupJobs(force),
    readRedis(force),
    readMySQL(force),
  ]);
}
async function submit(path: string, body: unknown = {}) {
  submitting.value = true;
  try {
    const j = await props.api<{ job_id: string }>(path, "POST", body);
    instanceOpen.value = false;
    databaseOpen.value = false;
    void refresh(true);
    await props.onJob(j.job_id);
    return true;
  } catch (e) {
    ElMessage.error((e as Error).message);
    return false;
  } finally {
    submitting.value = false;
  }
}
function newInstance() {
  if (!databaseInventoryReady.value || !createRequests.value?.canBegin || submitting.value) {
    ElMessage.warning("请先核对列表和原数据库创建请求");
    return;
  }
  const preferred = mysqlVersions.value.find((release) => release.id.startsWith("mysql-8.4")) || mysqlVersions.value[0];
  if (!preferred) return;
  const used = data.value.servers.map((x) => x.port);
  let port = 13306;
  while (used.includes(port)) port++;
  instance.value = { name: "", release_id: preferred.id, port };
  instanceOpen.value = true;
}
function newDatabase() {
  if (!databaseInventoryReady.value || !createRequests.value?.canBegin || submitting.value) {
    ElMessage.warning("请先核对列表和原数据库创建请求");
    return;
  }
  setDatabaseScope("active");
  database.value = {
    server_id: data.value.servers.find((x) => running(x.id))?.id || "",
    name: "",
  };
  databaseOpen.value = true;
}
async function createDatabaseResource(payload: DatabaseCreatePayload) {
  if (disposed || submitting.value || creating.value) return;
  const actor = props.actor, csrf = props.csrf;
  const current = () => !disposed && props.actor === actor && props.csrf === csrf;
  try {
    if (!createRequests.value) throw Error("原创建请求尚未读取");
    await createRequests.value.begin(payload);
    if (current() && createRequests.value.pending) {
      instanceOpen.value = false;
      databaseOpen.value = false;
    }
  } catch (e) {
    if (current()) ElMessage.error((e as Error).message);
  }
}
async function createdDatabaseResource(id: string) {
  instanceOpen.value = false;
  databaseOpen.value = false;
  void refresh(true);
  await viewCreatedDatabaseJob(id);
}
async function viewCreatedDatabaseJob(id: string) {
  const actor = props.actor, csrf = props.csrf;
  if (disposed) return;
  try { await props.onJob(id); }
  catch {
    if (!disposed && props.actor === actor && props.csrf === csrf)
      ElMessage.warning("创建任务已登记，进度暂不可读取，请从原请求或任务中心查看");
  }
}
function openImport() { importManager.value?.begin(); }
function openPermissions(db?: Database) {
  accountManager.value?.focusDatabase(db?.id);
  document.querySelector(".database-account-section")?.scrollIntoView({ behavior: "smooth", block: "start" });
}
defineExpose({ newDatabase, openImport, openPermissions, refresh });
function databaseCommand(db: Database, command: string) {
  if (command === "credentials") void showCredentials(db);
  else if (command === "backup") openBackup(db);
  else if (command === "overwrite") importManager.value?.beginOverwrite(db);
  else if (command === "migrate") openMigration(db);
  else if (command === "lifecycle") lifecycle.value?.begin(db);
  else if (command === "job") void databaseJob(db);
}
function runBulkAction(){if(bulkAction.value==='backup')void bulkBackup.value?.begin();}

async function operate(s: Server, action: string) {
  try {
    const view = serviceView(s);
    const label = view.actions.find((choice) => choice.action === action)?.label;
    if (action === "start" && view.state === "attention")
      await ElMessageBox.confirm(
        label === "保留运行"
          ? `将核对“${s.name}”的精确版本、端口和 SQL 身份，保留当前运行并开启自启。核验通过后更新面板记录。`
          : `将启动“${s.name}”并开启自启，核验 SQL 身份后更新面板记录。`,
        "核对数据库实例状态",
        { confirmButtonText: label || "启动", cancelButtonText: "取消", type: "warning" },
      );
    if (action === "stop")
      await ElMessageBox.confirm(
        `将停止“${s.name}”并关闭自启，连接此实例的应用将无法访问数据库。`,
        label === "保持停止" ? "确认停止状态" : "停止数据库实例",
        {
          confirmButtonText: label || "停止",
          cancelButtonText: "取消",
          type: "warning",
        },
      );
    await submit(`/databases/instances/${s.id}/${action}`);
  } catch (e) {
    if (e !== "cancel" && e !== "close") ElMessage.error((e as Error).message);
  }
}
async function showCredentials(db: Database) {
  try {
    credentials.value = await props.api<Record<string, string>>(
      `/databases/items/${db.id}/credentials`,
      "POST",
      {},
    );
    credentialsOpen.value = true;
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}
const backupTarget = ref<Database | null>(null);
const backupDialog = ref(false);
const backupConsistency = ref("single_transaction");
const backupDetails = ref<Backup | null>(null);
const backupDetailsOpen = ref(false);
function openBackup(db: Database) {
  backupTarget.value = db;
  backupConsistency.value = "single_transaction";
  backupDialog.value = true;
}
async function confirmBackup() {
  const db = backupTarget.value;
  if (!db || submitting.value) return;
  if (await submit(`/databases/items/${db.id}/backup`, { consistency: backupConsistency.value })) backupDialog.value = false;
}
function showBackupDetails(b: Backup) {
  backupDetails.value = b;
  backupDetailsOpen.value = true;
}
function backupObjectSummary(b: Backup) {
  const v = backupStoredObjects(b);
  return v ? `${v.views} 个视图，${v.routines} 个例程，${v.triggers} 个触发器，${v.events} 个事件` : "此备份未记录存储对象清单";
}
function backupDefinerSummary(b: Backup) {
  const v = backupStoredObjects(b);
  return v ? (v.definers.map(a => `${a.user || '(匿名)'}@${a.host}`).join("、") || "无存储对象定义者") : "未记录，请恢复前单独核对";
}
async function restore(b: Backup) {
  try {
    const target = data.value?.databases.find(d => d.id === b.database_id);
    if (!target) throw new Error("请刷新并选择已就绪的目标数据库");
    const body = await confirmMySQLRestore(b, target, props.api);
    await submit(`/databases/items/${b.database_id}/restore`, body);
  } catch (e) {
    if (e !== "cancel" && e !== "close") ElMessage.error((e as Error).message);
  }
}

const time = (s: string) =>
  formatPanelDateTime(s, {
    year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  }).replaceAll("/", "-");
onMounted(() => {
  narrowDatabaseLayout.addEventListener("change", updateDatabaseRowMenus);
  void refresh();
  timer = setInterval(refresh, 5000);
});
onUnmounted(() => {
  narrowDatabaseLayout.removeEventListener("change", updateDatabaseRowMenus);
  disposed = true;
  clearInterval(timer);
  credentials.value = {};
});
</script>
<template>
  <div class="database-manager">
    <el-alert
      v-if="error"
      :title="error"
      type="error"
      :closable="false"
      show-icon
    />
    <div class="database-summary">
      <div class="panel-card">
        <span class="database-summary-icon green"
          ><span class="database-cylinder" aria-hidden="true"></span
        ></span>
        <div class="database-summary-main">
          <small>数据库总数</small><strong>{{ inventoryCount(totalReadStatus, totalDatabaseCount) }}</strong
          >
        </div>
        <div class="database-summary-footer"><span>{{ totalReadStatus === 'ready' ? `MySQL ${activeDatabases.length} · Redis ${redisDatabases.length}` : inventoryNote(totalReadStatus) }}</span><span v-if="totalReadStatus === 'ready'">正常运行 <b>{{ healthyDatabaseCount }}</b></span></div>
      </div>
      <div class="panel-card">
        <span class="database-summary-icon blue"
          ><img :src="mysqlLogo" alt=""
        ></span>
        <div class="database-summary-main">
          <small>MySQL 数据库</small><strong>{{ inventoryCount(mysqlReadStatus, activeDatabases.length) }}</strong
          >
        </div>
        <div class="database-summary-footer"><span>{{ totalReadStatus === 'ready' ? `占比 ${totalDatabaseCount ? Math.round(activeDatabases.length / totalDatabaseCount * 100) : 0}%` : inventoryNote(mysqlReadStatus === 'ready' ? totalReadStatus : mysqlReadStatus) }}</span><span v-if="mysqlReadStatus === 'ready'">运行中 <b>{{ activeDatabases.filter((db) => databaseState(db) === 'ready').length }}</b></span></div>
      </div>
      <div class="panel-card">
        <span class="database-summary-icon red"
          ><img :src="redisLogo" alt=""
        ></span>
        <div class="database-summary-main">
          <small>Redis 数据库</small><strong>{{ inventoryCount(redisReadStatus, redisDatabases.length) }}</strong
          >
        </div>
        <div class="database-summary-footer"><span>{{ totalReadStatus === 'ready' ? `占比 ${totalDatabaseCount ? Math.round(redisDatabases.length / totalDatabaseCount * 100) : 0}%` : inventoryNote(redisReadStatus === 'ready' ? totalReadStatus : redisReadStatus, 'Redis 列表') }}</span><span v-if="redisReadStatus === 'ready'">运行中 <b>{{ redisInstances.filter((item) => item.status === 'running').length }}</b> 个实例</span></div>
      </div>
      <div class="panel-card">
        <span class="database-summary-icon orange"
          ><span class="database-warning" aria-hidden="true"></span
        ></span>
        <div class="database-summary-main">
          <small>异常告警</small
          ><strong>{{
            inventoryCount(totalReadStatus, attentionInstanceCount)
          }}</strong>
        </div>
        <div class="database-summary-footer"><span>{{ totalReadStatus === 'ready' ? '需要检查的数据库实例' : inventoryNote(totalReadStatus) }}</span></div>
      </div>
    </div>
    <DatabaseCreateRequests ref="createRequests" :actor="actor" :csrf="csrf" :servers="databaseInventoryReady ? data.servers : []" :api="api" @registered="createdDatabaseResource" @viewjob="viewCreatedDatabaseJob" @showjobs="emit('showjobs')" />
    <section class="panel-card list-card database-instances-section">
      <div class="table-toolbar">
        <div>
          <h2>MySQL 实例</h2>
          <small class="muted"
            >精确版本各自运行。启动会开启自启，停止会关闭自启。</small
          >
        </div>
        <div class="database-actions">
          <el-button @click="refresh(true)">刷新实例</el-button
          ><el-button
            type="primary"
            :disabled="!databaseInventoryReady || !mysqlVersions.length || !createRequests?.canBegin || submitting"
            @click="newInstance"
            >创建实例</el-button
          >
        </div>
      </div>
      <el-empty
        v-if="databaseInventoryReady && !data.servers.length"
        :description="
          mysqlVersions.length
            ? '创建第一个独立 MySQL 实例'
            : '先到运行环境安装 MySQL'
        "
        :image-size="64"
      />
      <p v-else-if="!databaseInventoryReady" class="database-read-note muted" role="status">{{ inventoryNote(mysqlReadStatus, 'MySQL 实例') }}</p>
      <div v-for="s in databaseInventoryReady ? data.servers : []" :key="s.id" class="database-instance">
        <span class="software-icon mysql">My</span>
        <div class="database-instance-main">
          <strong>{{ s.name }}</strong
          ><small
            >{{ s.release_id.replace("mysql-", "MySQL ") }} · 127.0.0.1:{{
              s.port
            }}</small
          ><small v-if="actual(s.id)">{{ actual(s.id)?.data_dir }}</small
          ><small v-if="serviceView(s).detail" class="database-instance-warning" role="status">{{ serviceView(s).detail }}</small
          ><el-tag
            v-if="s.release_id.startsWith('mysql-8.0')"
            type="warning"
            size="small"
            disable-transitions
            >8.0 已结束维护 · 兼容迁移</el-tag
          >
        </div>
        <el-tag
          :type="
            running(s.id)
              ? 'success'
              : s.status === 'creating'
                ? 'warning'
                : 'info'
          "
          disable-transitions
          >{{
            running(s.id)
              ? "运行正常"
              : s.status === "creating"
                ? "创建中"
                : stopped(s.id)
                  ? "已停止"
                  : "待核对"
          }}</el-tag
        >
        <div class="database-actions">
          <el-button v-for="choice in serviceView(s).actions" :key="choice.action"
            size="small"
            :disabled="submitting || s.status === 'creating'"
            @click="operate(s, choice.action)"
            >{{ choice.label }}</el-button
          ><el-button
            size="small"
            :disabled="submitting || !running(s.id)"
            @click="operate(s, 'restart')"
            >重启</el-button
          >
        </div>
      </div>
    </section>
    <section ref="databaseItemsSection" class="panel-card list-card database-items-section">
      <div class="table-toolbar">
        <div><h2>{{ databaseScope === 'trash' ? '数据库回收站' : '数据库列表' }}</h2></div>
        <div class="database-toolbar-controls">
          <el-input v-model="databaseSearch" clearable :suffix-icon="Search" aria-label="搜索数据库" placeholder="搜索数据库名、用户或备注..." />
          <el-select v-model="databaseType" aria-label="数据库类型筛选" @change="databasePage = 1"><el-option label="全部类型" value="all"/><el-option label="MySQL" value="mysql"/><el-option label="Redis" value="redis"/></el-select>
          <el-select v-model="databaseHealth" aria-label="数据库状态筛选"><el-option label="全部状态" value="all"/><template v-if="databaseScope === 'active'"><el-option label="运行中" value="ready"/><el-option label="已停止" value="stopped"/><el-option label="异常" value="attention"/><el-option label="操作中" value="working"/></template><el-option v-else label="已回收" value="quarantined"/></el-select>
          <el-button class="database-refresh" :icon="Refresh" aria-label="刷新" title="刷新" @click="refresh(true)" />
        </div>
      </div>
      <p v-if="databaseScope === 'trash'" class="database-trash-note">
        每库应用账号已锁定且撤销权限。数据、库名、原密码和备份仍保留，恢复数据库后可恢复依赖账号。
      </p>
      <el-table
        ref="databaseTable"
        :data="visibleDatabases"
        row-key="id"
        :max-height="290"
        :scrollbar-tabindex="0"
        role="region"
        aria-label="数据库列表，可上下左右滚动"
        @selection-change="(rows: Database[]) => selectedDatabases = rows"
        size="small"
        class="database-items-table database-desktop-table"
        :empty-text="databaseEmptyText"
        style="width: calc(100% - 32px); margin-inline: 16px"
      >
        <el-table-column type="selection" width="42" :reserve-selection="true" :selectable="canSelectBackup" />
        <el-table-column label="数据库名" width="155"
          ><template #default="{ row }"
            ><strong class="database-name">{{ row.name }}</strong></template
          ></el-table-column
        >
        <el-table-column label="类型" width="127"><template #default="{ row }"><span class="database-type"><img :src="row.engine === 'redis' ? redisLogo : mysqlLogo" alt="" />{{ row.engine === 'redis' ? 'Redis' : 'MySQL' }}</span></template></el-table-column>
        <el-table-column label="用户" width="115" prop="username" show-overflow-tooltip />
        <el-table-column label="大小" width="95"><template #default="{ row }">{{ row.engine === 'redis' ? (row.status === 'ready' ? `${row.redis_keys ?? 0} 键` : '—') : metricFor(row) ? backupSize(metricFor(row)!.bytes) : '—' }}</template></el-table-column>
        <el-table-column label="字符集" width="110"><template #default="{ row }">{{ row.engine === 'redis' ? '—' : metricFor(row)?.charset || '—' }}</template></el-table-column>
        <el-table-column label="状态" width="132"
          ><template #default="{ row }"
            ><span class="database-state" :class="databaseStatusType(databaseState(row))"><i />{{ databaseStatus(databaseState(row)) }}</span
            ></template
          ></el-table-column
        >
        <el-table-column label="最近备份" width="172"
          ><template #default="{ row }">{{ row.engine === 'redis' ? 'AOF 持久化' : latestBackup(row.id) ? time(latestBackup(row.id)!) : "—" }}</template></el-table-column
        >
        <el-table-column label="备注" width="234"><template #default="{ row }">{{ row.engine === 'redis' ? `逻辑库 db${row.redis_index}` : sourceName(row) }}</template></el-table-column>
        <el-table-column label="操作" width="219"><template #default="{ row }"><div class="database-row-actions">
          <el-button link type="primary" :disabled="row.status !== 'ready'" @click="row.engine === 'redis' ? openRedis(row.server_id, row.redis_index) : showCredentials(row)">管理</el-button>
          <el-button link type="primary" :disabled="row.engine === 'redis' || submitting || row.status !== 'ready' || !running(row.server_id)" @click="openBackup(row)">备份</el-button>
          <el-button v-if="row.engine !== 'redis'" link type="primary" :disabled="row.status !== 'ready'" @click="openPermissions(row)">权限</el-button>
          <el-dropdown v-if="row.engine !== 'redis' && databaseRowMenusVisible" trigger="click" popper-class="database-row-menu" @command="(command: string) => databaseCommand(row, command)">
            <el-button link type="primary">更多<el-icon class="database-action-chevron" aria-hidden="true"><ArrowDown /></el-icon></el-button>
            <template #dropdown><el-dropdown-menu>
            <el-dropdown-item command="credentials" :disabled="row.status !== 'ready'">连接信息</el-dropdown-item>
            <el-dropdown-item command="overwrite" :disabled="row.status !== 'ready' || !running(row.server_id)">覆盖导入</el-dropdown-item>
            <el-dropdown-item v-if="reviewedMigrationTargets(row).length" command="migrate" :disabled="row.status !== 'ready' || !running(row.server_id)">迁移至 8.4</el-dropdown-item>
            <el-dropdown-item command="lifecycle" :disabled="!running(row.server_id)">{{ row.status === 'quarantined' ? '恢复数据库' : '移入回收站' }}</el-dropdown-item>
            <el-dropdown-item command="job">查看任务</el-dropdown-item>
          </el-dropdown-menu></template></el-dropdown><el-button v-else-if="row.engine === 'redis'" link type="primary" @click="openRedis()">实例</el-button>
        </div></template></el-table-column>
      </el-table>
      <div class="database-mobile-list">
        <article
          v-for="db in visibleDatabases"
          :key="db.id"
          class="database-mobile-item"
        >
          <div class="database-mobile-title">
            <div class="database-mobile-name"><el-checkbox
              v-if="db.engine !== 'redis' && databaseScope !== 'trash'"
              :model-value="selectedDatabases.some(row => row.id === db.id)"
              :disabled="!canSelectBackup(db)"
              :aria-label="`选择 ${db.name} 备份`"
              @change="(checked: boolean | string | number) => selectMobileBackup(db, checked === true)"
            /><strong>{{ db.name }}</strong></div>
            <el-tag
              :type="databaseStatusType(databaseState(db))"
              size="small"
              disable-transitions
              >{{ databaseStatus(databaseState(db)) }}</el-tag
            >
          </div>
          <small>{{ sourceName(db) }}</small
          ><small>{{ db.username }}</small>
          <div class="database-mobile-buttons">
            <template v-if="db.engine === 'redis'"><el-button size="small" @click="openRedis(db.server_id, db.redis_index)">浏览 Redis 键</el-button></template>
            <template v-else-if="db.status !== 'quarantined'"
              ><el-button
                size="small"
                :disabled="db.status !== 'ready'"
                @click="showCredentials(db)"
                >连接信息</el-button
              ><el-button
                size="small"
                :disabled="db.status !== 'ready'"
                @click="openPermissions(db)"
                >权限</el-button
              ><el-button
                size="small"
                :disabled="
                  submitting || db.status !== 'ready' || !running(db.server_id)
                "
                @click="openBackup(db)"
                >备份</el-button
              ><el-button
                size="small"
                :disabled="db.status !== 'ready' || !running(db.server_id)"
                @click="importManager?.beginOverwrite(db)"
                >覆盖导入</el-button
              ><el-button
                v-if="reviewedMigrationTargets(db).length"
                size="small"
                :disabled="
                  submitting || db.status !== 'ready' || !running(db.server_id)
                "
                @click="openMigration(db)"
                >迁移至 8.4</el-button
              ><el-button
                size="small"
                type="danger"
                plain
                :disabled="db.status !== 'ready' || !running(db.server_id)"
                @click="lifecycle?.begin(db)"
                >移入回收站</el-button
              ></template
            >
            <el-button
              v-else
              size="small"
              type="primary"
              :disabled="!running(db.server_id)"
              @click="lifecycle?.begin(db)"
              >恢复数据库</el-button
            >
            <el-button size="small" text @click="databaseJob(db)"
              >查看任务</el-button
            >
          </div>
        </article>
        <el-empty
          v-if="!filteredDatabases.length"
          :description="databaseEmptyText"
          :image-size="50"
        />
      </div>
      <div class="database-table-footer">
        <div class="database-bulk-controls"><el-select v-model="bulkAction" aria-label="批量操作"><el-option label="批量备份" value="backup" /></el-select><el-button :loading="bulkBackup?.busy" :disabled="!selectedDatabases.length || !bulkBackup?.ready || bulkBackup?.unfinished" @click="runBulkAction">应用</el-button><el-button link :icon="databaseScope === 'trash' ? Back : Delete" @click="setDatabaseScope(databaseScope === 'trash' ? 'active' : 'trash')">{{ databaseScope === 'trash' ? '返回数据库' : '回收站' }}</el-button></div>
        <div class="database-page-controls"><span>{{ listReadStatus === 'ready' ? `共 ${filteredDatabases.length} 条` : filteredDatabases.length ? `已读取 ${filteredDatabases.length} 条 · 列表未完整` : inventoryNote(listReadStatus) }}</span><el-pagination v-model:current-page="databasePage" :page-size="databasePageSize" :total="filteredDatabases.length" layout="prev, pager, next" background /><el-select v-model="databasePageSize" class="database-page-size" aria-label="数据库每页数量"><el-option v-for="size in [10, 20, 50]" :key="size" :value="size" :label="`${size} 条/页`" /></el-select></div>
      </div>
      <DatabaseBulkBackup ref="bulkBackup" :api="api" :csrf="csrf" :selection="bulkSelection" :eligible="bulkEligible" :instances="data.servers" @prepared="bulkPrepared" @submitted="refresh(true)" @job="onJob" />
    </section>
    <div class="database-analytics">
      <section class="panel-card database-analytics-card">
        <div class="database-analytics-heading"><h2>数据库连接统计</h2><span class="database-chart-legend"><span :title="`当前 MySQL 连接数：${mysqlConnectionsReady ? currentMySQLConnections : '暂不可读取'}`"><i class="mysql-dot"></i>MySQL 连接数</span><span :title="`当前 Redis 连接数：${redisConnectionsReady ? currentRedisConnections : '暂不可读取'}`"><i class="redis-dot"></i>Redis 连接数</span></span></div>
        <div class="database-connection-chart" aria-label="最近 24 小时服务器实际连接数采样">
          <div class="database-chart-grid" aria-hidden="true"><span v-for="tick in 5" :key="tick">{{ connectionMax * (5 - tick) / 4 }}</span></div>
          <svg viewBox="0 0 100 100" preserveAspectRatio="none" role="group" tabindex="0" aria-label="MySQL 和 Redis 连接趋势，左右方向键查看采样，Escape 关闭读数" @pointermove="connectionHover" @pointerleave="selectedConnectionAt = null" @focus="selectConnection(connectionSamples.length - 1)" @blur="selectedConnectionAt = null" @keydown="connectionKey">
            <g v-for="plot in connectionPlots" :key="plot.kind">
              <template v-for="(segment, index) in plot.segments" :key="index">
                <polygon v-if="segment.area" :points="segment.area" :class="`${plot.kind}-area`" />
              </template>
            </g>
            <g v-for="plot in connectionPlots" :key="plot.kind">
              <template v-for="(segment, index) in plot.segments" :key="index">
                <polyline v-if="segment.area" :points="segment.points" :class="`${plot.kind}-line`" />
                <circle v-else :cx="segment.x" :cy="segment.y" r="1.5" :class="`${plot.kind}-point`" />
              </template>
            </g>
            <line v-if="hoveredConnection && connectionHoverIndex !== null" :x1="connectionX(connectionHoverIndex)" y1="0" :x2="connectionX(connectionHoverIndex)" y2="100" stroke="#7f9ab7" stroke-dasharray="2 2" vector-effect="non-scaling-stroke" />
            <circle v-if="hoveredConnection?.mysql !== null && hoveredConnection && connectionHoverIndex !== null" :cx="connectionX(connectionHoverIndex)" :cy="100 - hoveredConnection.mysql / connectionMax * 100" r="2" fill="#0ca85c" stroke="white" stroke-width="1" vector-effect="non-scaling-stroke" />
            <circle v-if="hoveredConnection?.redis !== null && hoveredConnection && connectionHoverIndex !== null" :cx="connectionX(connectionHoverIndex)" :cy="100 - hoveredConnection.redis / connectionMax * 100" r="2" fill="#1579ef" stroke="white" stroke-width="1" vector-effect="non-scaling-stroke" />
          </svg>
          <div v-if="hoveredConnection && connectionHoverIndex !== null" class="database-connection-tooltip" :style="{ left: `${Math.max(18, Math.min(80, connectionX(connectionHoverIndex)))}%` }" role="status"><strong>{{ formatPanelDateTime(hoveredConnection.at) }}</strong><span><i class="mysql-dot"></i>MySQL：{{ hoveredConnection.mysql === null ? '暂不可用' : `${hoveredConnection.mysql} 个连接` }}</span><span><i class="redis-dot"></i>Redis：{{ hoveredConnection.redis === null ? '暂不可用' : `${hoveredConnection.redis} 个连接` }}</span></div>
        </div>
        <div class="database-chart-axis">
          <div v-if="connectionSamples.length" class="database-chart-ticks" aria-hidden="true">
            <span v-for="(label, index) in connectionTicks" :key="index">{{ label }}</span>
          </div>
          <span role="status" class="database-chart-status" :class="{ 'with-samples': connectionHistoryReady && connectionSamples.length }" aria-live="polite">{{ connectionHistoryText }}</span>
        </div>
      </section>
      <section class="panel-card database-analytics-card database-backup-states">
        <div class="database-analytics-heading"><h2>备份任务状态</h2><button class="database-analytics-link" type="button" @click="backupJobsOpen = true">查看更多 ›</button></div>
        <div class="database-analytics-body">
          <div v-for="job in recentBackupJobs" :key="job.id" class="database-analytics-row" :title="job.error || backupJobLabel(job.state)">
            <span><i class="database-job-mark" :class="job.state">{{ job.state === 'succeeded' ? '✓' : job.state === 'failed' || job.state === 'needs_attention' ? '!' : '·' }}</i>{{ job.database_name || job.site_name || '数据库备份' }}</span><span :class="job.state === 'succeeded' ? 'healthy' : job.state === 'failed' || job.state === 'needs_attention' ? 'database-job-failed' : 'database-job-pending'">{{ backupJobLabel(job.state) }}</span><span>{{ time(job.updated_at || job.created_at) }}</span><span>{{ job.state === 'succeeded' && job.backup_bytes !== undefined ? backupSize(job.backup_bytes) : job.state === 'succeeded' ? '完成' : '任务' }}</span>
          </div>
          <div v-if="!recentBackupJobs.length && databaseInventoryReady" v-for="backup in data.backups.slice(0, 5)" :key="backup.id" class="database-analytics-row">
            <span><i class="database-success-dot">✓</i>{{ dbName(backup.database_id) }}</span><span class="healthy">备份成功</span><span>{{ time(backup.created_at) }}</span><span>{{ backupSize(backup.bytes) }}</span>
          </div>
          <p v-if="!backupJobsReady" class="muted">{{ inventoryEmptyText(backupJobsReadStatus, '备份任务状态', '') }}<template v-if="databaseInventoryReady">下方仅显示已完成的备份文件。</template></p>
          <p v-else-if="!recentBackupJobs.length && !data.backups.length" class="muted">暂无数据库备份任务</p>
        </div>
      </section>
      <section class="panel-card database-analytics-card database-distribution">
        <div class="database-analytics-heading"><h2>数据库使用情况</h2><button class="database-analytics-link" type="button" @click="storageDetailsOpen = true">查看详情 ›</button></div>
        <div class="database-analytics-body">
          <div class="database-distribution-ring" :class="{ 'database-distribution-unmeasured': !databaseUsedBytes }" :style="{ '--healthy-percent': `${mysqlUsedPercent}%` }"><strong>{{ storageSize(databaseUsedBytes) }}</strong><small>{{ storageLabel }}</small></div>
          <div class="database-distribution-legend">
            <span><i class="healthy-dot"></i>MySQL <b>{{ engineStorageSize(mysqlStorage) }}</b></span>
            <span><i class="backup-dot"></i>Redis <b>{{ engineStorageSize(redisStorage) }}</b></span>
          </div>
        </div>
      </section>
    </div>
    <DatabaseLifecycleDialog
      ref="lifecycle"
      :api="api"
      :servers="data.servers"
      :on-job="onJob"
      @changed="lifecycleChanged"
    />
    <DatabaseAccountManager
      ref="accountManager"
      :api="api"
      :servers="data.servers"
      :databases="data.databases"
      :on-job="onJob"
      @changed="refresh(true)"
    />
    <DatabaseImportManager
      ref="importManager"
      :api="api"
      :csrf="csrf"
      :servers="data.servers"
      :on-job="onJob"
      @changed="refresh(true)"
    />
    <section class="panel-card list-card">
      <div class="table-toolbar">
        <div>
          <h2>数据库备份</h2>
          <small class="muted"
            >恢复前自动保存当前数据。跨版本变更使用独立实例迁移。</small
          >
        </div>
      </div>
      <el-table
        :data="visibleBackups"
        class="database-backups-table database-desktop-table"
        :empty-text="backupEmptyText"
        style="width: 100%"
      >
        <el-table-column label="数据库" min-width="180"
          ><template #default="{ row }"
            ><strong>{{ dbName(row.database_id) }}</strong
            ><small class="database-cell-small">{{
              serverName(row.server_id)
            }}</small></template
          ></el-table-column
        >
        <el-table-column label="创建时间" min-width="185"
          ><template #default="{ row }">{{
            time(row.created_at)
          }}</template></el-table-column
        >
        <el-table-column label="版本 / 大小" width="145"
          ><template #default="{ row }"
            >{{ row.version }} · {{ backupSize(row.bytes) }}</template
          ></el-table-column
        >
        <el-table-column label="校验" width="125"
          ><template #default="{ row }"
            ><span :title="row.sha256"
              >{{ row.sha256.slice(0, 10) }}…</span
            ></template
          ></el-table-column
        >
        <el-table-column label="操作" width="220"
          ><template #default="{ row }"
            ><el-button link type="primary" @click="showBackupDetails(row)">详情</el-button><a
              class="database-download"
              :href="apiURL(`/databases/backups/${row.id}/download`)"
              :aria-label="`${dbName(row.database_id)} 下载 SQL`"
              :data-backup-id="row.id"
              download
              target="_blank"
              rel="noopener noreferrer"
              >下载 SQL</a
            ><el-button
              link
              type="primary"
              :disabled="submitting || !running(row.server_id)"
              @click="restore(row)"
              >恢复</el-button
            ></template
          ></el-table-column
        >
      </el-table>
      <div class="database-mobile-list">
        <article
          v-for="b in visibleBackups"
          :key="b.id"
          class="database-mobile-item"
        >
          <div class="database-mobile-title">
            <strong>{{ dbName(b.database_id) }}</strong>
            <div class="database-backup-actions">
              <el-button link type="primary" @click="showBackupDetails(b)">详情</el-button>
              <a
                class="database-download"
                :href="apiURL(`/databases/backups/${b.id}/download`)"
                :aria-label="`${dbName(b.database_id)} 下载 SQL`"
                :data-backup-id="b.id"
                download
                target="_blank"
                rel="noopener noreferrer"
                >下载 SQL</a
              ><el-button
                size="small"
                :disabled="submitting || !running(b.server_id)"
                @click="restore(b)"
                >恢复</el-button
              >
            </div>
          </div>
          <small>{{ serverName(b.server_id) }}</small
          ><small>{{ time(b.created_at) }}</small
          ><small
            >MySQL {{ b.version }} · {{ backupSize(b.bytes) }} ·
            {{ b.sha256.slice(0, 10) }}…</small
          >
        </article>
        <el-empty
          v-if="!visibleBackups.length"
          :description="backupEmptyText"
          :image-size="50"
        />
      </div>
      <el-dialog v-model="backupDialog" :title="`备份数据库 ${backupTarget?.name || ''}`" width="min(520px, 94vw)" :close-on-click-modal="!submitting" :close-on-press-escape="!submitting" :show-close="!submitting" append-to-body>
        <el-radio-group v-model="backupConsistency" class="database-backup-modes" :disabled="submitting">
          <el-radio value="single_transaction">事务备份</el-radio>
          <small>适合 InnoDB，不暂停同实例写入；期间请勿修改表结构。MyISAM 等非事务表不保证同一时点的一致性。</small>
          <el-radio value="global_read_lock">实例读锁备份</el-radio>
          <small>适合包含非事务表的数据库。备份期间暂停此 MySQL 实例所有数据库的写入和 DDL，请选择维护时段。</small>
        </el-radio-group>
        <template #footer><el-button :disabled="submitting" @click="backupDialog = false">取消</el-button><el-button type="primary" :loading="submitting" @click="confirmBackup">开始备份</el-button></template>
      </el-dialog>
      <el-dialog v-model="backupDetailsOpen" title="数据库备份详情" width="min(650px, 94vw)" append-to-body>
        <template v-if="backupDetails">
          <el-alert :title="backupDetails.provenance ? '来源信息已记录' : '旧备份：来源信息未记录'" :type="backupDetails.provenance ? 'info' : 'warning'" :closable="false" />
          <p class="database-backup-conditions">{{ backupRestoreDescription(backupDetails) }}</p>
          <el-descriptions class="database-backup-provenance" :column="1" border>
            <el-descriptions-item label="数据库">{{ dbName(backupDetails.database_id) }}</el-descriptions-item>
            <el-descriptions-item label="版本">MySQL {{ backupDetails.version }}</el-descriptions-item>
            <el-descriptions-item label="SQL 大小">{{ backupSize(backupDetails.bytes) }}</el-descriptions-item>
            <el-descriptions-item label="SQL SHA-256">{{ backupDetails.sha256 }}</el-descriptions-item>
            <template v-if="backupDetails.provenance">
              <el-descriptions-item label="备份工具">{{ backupDetails.provenance.tool_version }}</el-descriptions-item>
              <el-descriptions-item label="工具 SHA-256">{{ backupDetails.provenance.tool_sha256 }}</el-descriptions-item>
              <el-descriptions-item label="源字符集">{{ backupDetails.provenance.character_set }} / {{ backupDetails.provenance.collation }}</el-descriptions-item>
              <el-descriptions-item label="源全局 SQL mode">{{ backupDetails.provenance.sql_mode || '空' }}</el-descriptions-item>
              <el-descriptions-item label="表数量">{{ backupDetails.provenance.base_tables }} 张基本表，包含 {{ backupDetails.provenance.non_transactional_tables }} 张非事务表</el-descriptions-item>
              <el-descriptions-item label="存储对象">{{ backupObjectSummary(backupDetails) }}</el-descriptions-item>
              <el-descriptions-item label="定义者账号">{{ backupDefinerSummary(backupDetails) }}</el-descriptions-item>
              <el-descriptions-item label="备份方式">{{ backupDetails.provenance.snapshot_mode === 'global_read_lock' ? '持有实例读锁' : 'InnoDB 事务快照' }}</el-descriptions-item>
              <el-descriptions-item label="实际起止">{{ time(backupDetails.provenance.started_at) }} — {{ time(backupDetails.provenance.completed_at) }}</el-descriptions-item>
            </template>
          </el-descriptions>
        </template>
        <template #footer><el-button @click="backupDetailsOpen = false">关闭</el-button></template>
      </el-dialog>
      <el-pagination
        v-if="data.backups.length > 5"
        v-model:current-page="backupPage"
        :page-size="5"
        :total="data.backups.length"
        layout="prev, pager, next"
        class="database-pagination"
      />
    </section>
    <el-dialog v-model="backupJobsOpen" title="数据库备份任务" width="min(700px, 94vw)">
      <p class="database-storage-note">最近 {{ backupJobs.length }} 条数据库备份任务；按创建时间排序，不受任务中心最近 100 条总任务的截断影响。</p>
      <div v-if="backupJobsReady" class="database-backup-job-list">
        <article v-for="job in backupJobs" :key="job.id">
          <span><strong>{{ job.database_name || job.site_name || '数据库备份' }}</strong><small>{{ time(job.updated_at || job.created_at) }}<template v-if="job.backup_bytes !== undefined"> · {{ backupSize(job.backup_bytes) }}</template><template v-if="job.error"> · {{ job.error }}</template></small></span>
          <b :class="job.state === 'succeeded' ? 'healthy' : job.state === 'failed' || job.state === 'needs_attention' ? 'database-job-failed' : 'database-job-pending'">{{ backupJobLabel(job.state) }}</b>
          <el-button link type="primary" @click="openBackupJob(job)">查看任务</el-button>
        </article>
        <p v-if="!backupJobs.length" class="muted">暂无数据库备份任务。</p>
      </div>
      <p v-else class="muted">备份任务状态暂不可用，请刷新数据库页后重试。</p>
    </el-dialog>
    <el-dialog v-model="storageDetailsOpen" title="数据库使用详情" width="min(600px, 94vw)">
      <p class="database-storage-note">{{ storageLabel }} {{ storageSize(databaseUsedBytes) }}；MySQL 为使用中数据库的估算值（不含回收站），Redis 为运行实例当前内存。停止或不可读取的项目不计为零，此处不代表磁盘剩余空间。</p>
      <p v-if="!storageSummary.complete" class="database-storage-note">已取得 {{ storageSummary.measured }} 项，{{ storageSummary.missing }} 项暂不可统计。<template v-if="!databaseInventoryReady">MySQL 列表暂不可读取。</template><template v-if="!redisStorageReady">Redis 列表暂不可读取。</template></p>
      <div class="database-storage-list">
        <div v-for="row in storageRows" :key="row.id" class="database-storage-row">
          <span><strong>{{ row.name }}</strong><small>{{ row.source }}</small></span>
          <b :title="row.bytes === null ? row.reason : undefined">{{ row.bytes === null ? row.reason : backupSize(row.bytes) }}</b>
        </div>
        <p v-if="!storageRows.length" class="muted">{{ databaseInventoryReady && redisStorageReady ? "暂无使用中的数据库或 Redis 实例。" : "列表暂不可读取，请刷新后重试。" }}</p>
      </div>
    </el-dialog>
    <el-dialog
      v-model="instanceOpen"
      title="创建 MySQL 实例"
      width="500px"
      destroy-on-close
      :close-on-click-modal="!creating"
      :close-on-press-escape="!creating"
      :show-close="!creating"
    >
      <el-form
        label-position="top"
        :disabled="creating || !createRequests?.canBegin"
        @submit.prevent="createDatabaseResource({kind:'instance',name:instance.name.trim(),release_id:instance.release_id,port:instance.port})"
      >
        <el-form-item label="实例名称"
          ><el-input
            v-model="instance.name"
            aria-label="实例名称"
            maxlength="40"
            placeholder="例如：主业务数据库"
        /></el-form-item>
        <el-form-item label="MySQL 版本"
          ><el-select
            v-model="instance.release_id"
            aria-label="实例 MySQL 版本"
            style="width: 100%"
            ><el-option
              v-for="r in mysqlVersions"
              :key="r.id"
              :value="r.id"
              :label="
                r.version +
                (r.version.startsWith('8.4') ? ' · LTS' : ' · 已结束维护')
              " /></el-select
        ></el-form-item>
        <el-alert
          v-if="instance.release_id.startsWith('mysql-8.0')"
          title="MySQL 8.0 已结束常规维护，建议仅用于兼容和迁移。"
          type="warning"
          :closable="false"
        />
        <el-form-item label="本机端口"
          ><el-input-number
            v-model="instance.port"
            aria-label="MySQL 本机端口"
            :min="13306"
            :max="13999"
        /></el-form-item>
        <p class="muted">
          自动生成私有管理凭据。实例使用独立数据目录、系统用户、socket 和服务。
        </p>
        <el-button
          native-type="submit"
          type="primary"
          :loading="creating"
          :disabled="!instance.name.trim() || !createRequests?.canBegin || submitting"
          >创建实例</el-button
        >
      </el-form>
    </el-dialog>
    <el-dialog
      v-model="databaseOpen"
      title="创建数据库"
      width="500px"
      destroy-on-close
      :close-on-click-modal="!creating"
      :close-on-press-escape="!creating"
      :show-close="!creating"
    >
      <el-form
        label-position="top"
        :disabled="creating || !createRequests?.canBegin"
        @submit.prevent="
          createDatabaseResource({kind:'database',server_id:database.server_id,name:database.name})
        "
      >
        <el-form-item label="所属实例"
          ><el-select
            v-model="database.server_id"
            aria-label="数据库所属实例"
            style="width: 100%"
            ><el-option
              v-for="s in data.servers.filter((s) => running(s.id))"
              :key="s.id"
              :value="s.id"
              :label="
                s.name + ' · ' + s.release_id.replace('mysql-', '')
              " /></el-select
        ></el-form-item>
        <el-form-item label="数据库名称"
          ><el-input
            v-model="database.name"
            aria-label="数据库名称"
            maxlength="32"
            placeholder="小写字母开头，可含数字与下划线"
        /></el-form-item>
        <p class="muted">
          使用 utf8mb4，自动创建独立账号与随机密码。连接信息可在完成后查看。
        </p>
        <el-button
          native-type="submit"
          type="primary"
          :loading="creating"
          :disabled="
            !database.server_id || !/^[a-z][a-z0-9_]{0,31}$/.test(database.name) || !createRequests?.canBegin || submitting
          "
          >创建数据库</el-button
        >
      </el-form>
    </el-dialog>
    <el-dialog
      v-model="migrationOpen"
      title="迁移至 MySQL 8.4"
      width="530px"
      destroy-on-close
    >
      <el-alert
        title="迁移期间会暂停源实例写入，读取仍可进行。完成或进程中断后会自动解除。"
        type="warning"
        :closable="false"
      />
      <el-form label-position="top" @submit.prevent="migrate">
        <el-form-item label="源数据库"
          ><el-input :model-value="migrationSource?.name" readonly
        /></el-form-item>
        <el-form-item label="目标 8.4 实例"
          ><el-select
            v-model="migrationTarget"
            aria-label="迁移目标实例"
            style="width: 100%"
            ><el-option
              v-for="s in migrationTargets"
              :key="s.id"
              :value="s.id"
              :label="s.name + ' · ' + s.release_id.replace(/^mysql-/, '') + ' · ' + s.port" /></el-select
        ></el-form-item>
        <p class="muted">
          目标必须没有同名数据库。系统复制数据与对象并逐行核对，保留源库与备份。迁移后需核对新连接信息，再调整应用连接；两个实例将各自接收写入。
        </p>
        <el-form-item label="输入源数据库名称确认"
          ><el-input v-model="migrationConfirm" aria-label="迁移确认数据库名称"
        /></el-form-item>
        <el-button
          native-type="submit"
          type="primary"
          :loading="submitting"
          :disabled="!migrationReady || submitting"
          >开始迁移</el-button
        >
      </el-form>
    </el-dialog>
    <el-dialog
      v-model="credentialsOpen"
      title="数据库连接信息"
      width="500px"
      destroy-on-close
      @closed="credentials = {}"
    >
      <el-form label-position="top"
        ><el-form-item label="数据库"
          ><el-input
            :model-value="credentials.database"
            readonly /></el-form-item
        ><el-form-item label="主机与端口"
          ><el-input
            :model-value="credentials.host + ':' + credentials.port"
            readonly /></el-form-item
        ><el-form-item label="用户名"
          ><el-input
            :model-value="credentials.username"
            readonly /></el-form-item
        ><el-form-item label="密码"
          ><el-input
            :model-value="credentials.password"
            type="password"
            show-password
            readonly /></el-form-item
      ></el-form>
      <p class="muted">
        这里的地址供同一 Linux 虚拟机内的应用连接。每次查看都会记入操作日志。
      </p>
    </el-dialog>
  </div>
</template>
<style scoped>
.database-backup-modes {
  display: grid;
  justify-items: start;
  gap: 8px;
  width: 100%;
}
.database-backup-modes small, .database-backup-conditions {
  font-size: 13px;
  line-height: 1.65;
  color: var(--el-text-color-regular);
  overflow-wrap: anywhere;
}
.database-backup-modes small { margin: -6px 0 12px; }
.database-backup-provenance :deep(.el-descriptions__content) { overflow-wrap: anywhere; word-break: break-word; }
.database-scope {
  margin: 0;
}
.database-toolbar-controls {
  display: flex;
  align-items: center;
  gap: 12px;
}
.database-trash-note {
  padding: 0 22px 18px;
  font-size: 13px;
  color: #718078;
}
.database-pagination {
  padding: 16px 24px;
}
.database-manager {
  display: grid;
  gap: 24px;
  min-width: 0;
}
.database-manager > * {
  order: 4;
}
.database-manager > .database-summary {
  order: 1;
}
.database-manager > .database-items-section {
  order: 2;
  min-height: 395px;
  display: flex;
  flex-direction: column;
}
.database-manager > .database-analytics {
  order: 3;
}
.database-manager > .database-instances-section {
  order: 4;
}
.database-manager .database-items-section :deep(.el-table__cell) {
  padding: 3px 0;
}
.database-manager .database-items-section :deep(.el-table__body td.el-table__cell) {
  height: 32px;
}
.database-manager .database-items-section :deep(.cell) {
  line-height: 20px;
}
.database-manager .database-items-section :deep(.el-table__body tr) {
  height: 32px;
}
.database-desktop-table :deep(.el-scrollbar__wrap:focus-visible) {
  outline: 2px solid var(--el-color-primary);
  outline-offset: -2px;
}
.database-table-footer { min-height: 43px; display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 5px 15px; border-top: 1px solid #e9eef5; color: #657895; font-size: 14px; margin-top: auto; }
.database-table-footer > div { display: flex; align-items: center; gap: 9px; }
.database-bulk-controls .el-select { width: 105px; }.database-bulk-controls .el-button { margin: 0; }
.database-table-footer :deep(.el-pagination) { --el-pagination-button-width: 27px; --el-pagination-button-height: 27px; }
.database-page-controls > span { white-space: nowrap; }
.database-page-controls :deep(.el-pagination) { flex: none; --el-pagination-button-width: 30px; --el-pagination-button-height: 30px; }
.database-page-controls .database-page-size { width: 98px; }
.database-manager .database-items-section :deep(.el-table__body td:nth-child(3) .cell) {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.database-name {
  display: block;
  color: #0a9654;
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.database-row-actions {
  display: flex;
  align-items: center;
  white-space: nowrap;
  gap: 2px;
}
.database-row-actions :deep(.el-button) {
  font-size: 14px;
  margin: 0;
  padding: 0;
}
.database-row-actions > :deep(.el-button + .el-button),
.database-row-actions > .el-dropdown {
  margin-inline-start: 10px;
  padding-inline-start: 10px;
  border-inline-start: 1px solid #d7e1ec;
}
.database-row-actions > :deep(.el-button.is-disabled) { color: var(--el-text-color-secondary); }
.database-action-chevron { margin-inline-start: 4px; font-size: 11px; }
.database-analytics {
  display: grid;
  grid-template-columns: 519fr 462fr 429fr;
  gap: 12px;
  min-width: 0;
}
.database-analytics-card {
  min-width: 0;
  min-height: 216px;
  padding: 15px 17px;
}
.database-analytics-heading {
  min-height: 31px;
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  padding-bottom: 9px;
  border-bottom: 1px solid #e9edf3;
}
.database-manager .database-analytics-heading h2 { margin: 0; font-size: 18px; line-height: 22px; }
.database-analytics-heading > .muted { white-space: nowrap; font-size: 12px; }
.database-analytics-link { border: 0; padding: 0; background: transparent; color: #536984; font: inherit; font-size: 12px; white-space: nowrap; cursor: pointer; }
.database-analytics-link:hover, .database-analytics-link:focus-visible { color: #079a54; text-decoration: underline; }
.database-storage-note { margin: 0 0 12px; color: #60738c; font-size: 12px; line-height: 1.6; }
.database-storage-list { max-height: 430px; overflow: auto; border: 1px solid #e5edf4; border-radius: 6px; }
.database-storage-row { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 9px 12px; border-bottom: 1px solid #edf1f6; }
.database-storage-row:last-child { border-bottom: 0; }
.database-storage-row span { display: grid; min-width: 0; gap: 3px; }
.database-storage-row strong { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #263955; font-size: 13px; }
.database-storage-row small { color: #71819a; }
.database-storage-row b { flex: none; color: #34445b; font-size: 12px; }
.database-backup-job-list { max-height: 450px; overflow: auto; border: 1px solid #e5edf4; border-radius: 6px; }
.database-backup-job-list article { display: flex; align-items: center; gap: 12px; padding: 9px 12px; border-bottom: 1px solid #edf1f6; }
.database-backup-job-list article:last-child { border-bottom: 0; }
.database-backup-job-list article > span { display: grid; min-width: 0; flex: 1; gap: 3px; }
.database-backup-job-list article strong { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #263955; font-size: 13px; }
.database-backup-job-list article small { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #71819a; }
.database-backup-job-list article b { flex: none; font-size: 12px; }
.database-backup-job-list > .muted { padding: 12px; }
.database-chart-legend { display: inline-flex; align-items: center; gap: 5px; white-space: nowrap; color: #576781; font-size: 14px; }
.database-chart-legend > span { display: inline-flex; align-items: center; gap: 5px; }
.database-chart-legend i { width: 9px; height: 9px; border-radius: 50%; margin-left: 8px; }
.database-chart-legend .mysql-dot { background: #0ca85c; }
.database-chart-legend .redis-dot { background: #1579ef; }
.database-connection-chart { position: relative; height: 122px; margin: 12px 4px 0 34px; }
.database-chart-grid {
  --connection-grid-line: #e6edf5;
  position: absolute;
  inset: 0;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  background:
    repeating-linear-gradient(to right, transparent 0 calc(100% / 6 - 1px), var(--connection-grid-line) calc(100% / 6 - 1px) calc(100% / 6)),
    repeating-linear-gradient(to bottom, transparent 0 calc(25% - 1px), var(--connection-grid-line) calc(25% - 1px) 25%);
  border: 1px solid var(--connection-grid-line);
}
.database-chart-grid span { position: relative; left: -37px; width: 32px; text-align: right; color: #667890; font-size: 10px; line-height: 1; }
.database-connection-chart svg { position: absolute; inset: 0; width: 100%; height: 100%; overflow: visible; }
.database-connection-chart svg:focus-visible { outline: 2px solid #0ca85c; outline-offset: 3px; }
.database-connection-tooltip { position: absolute; z-index: 2; top: 8px; display: grid; gap: 5px; min-width: 154px; padding: 8px 10px; border: 1px solid #dce5ef; border-radius: 6px; background: #fff; box-shadow: 0 4px 16px #122a4226; color: #314665; font-size: 13px; pointer-events: none; transform: translateX(-50%); }
.database-connection-tooltip strong { font-weight: 600; color: #243955; }
.database-connection-tooltip span { display: flex; align-items: center; gap: 7px; white-space: nowrap; }
.database-connection-tooltip i { width: 7px; height: 7px; border-radius: 50%; }
.database-connection-tooltip .mysql-dot { background: #0ca85c; }
.database-connection-tooltip .redis-dot { background: #1579ef; }
.database-connection-chart polyline { fill: none; stroke-width: 1.3; vector-effect: non-scaling-stroke; stroke-linecap: round; stroke-linejoin: round; }
.database-connection-chart .mysql-line { stroke: #0ca85c; }
.database-connection-chart .redis-line { stroke: #1579ef; }
.database-connection-chart .mysql-area { fill: #0ca85c; fill-opacity: .16; }
.database-connection-chart .redis-area { fill: #1579ef; fill-opacity: .14; }
.database-connection-chart .mysql-point { fill: #0ca85c; }
.database-connection-chart .redis-point { fill: #1579ef; }
.database-chart-axis { position: relative; min-height: 16px; margin: 2px 4px 0 34px; color: #63748b; font-size: 12px; line-height: 16px; text-align: center; }
.database-chart-ticks { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)) 0; font-variant-numeric: tabular-nums; white-space: nowrap; }
.database-chart-ticks span { justify-self: start; transform: translateX(-50%); }
.database-chart-ticks span:last-child { justify-self: end; transform: translateX(50%); }
.database-chart-status.with-samples { position: absolute; width: 1px; height: 1px; clip-path: inset(50%); overflow: hidden; }
.database-analytics-body {
  display: grid;
  gap: 7px;
  font-size: 14px;
}
.database-analytics-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 64px 113px 54px;
  gap: 10px;
  align-items: center;
  padding: 6px 0;
  border-bottom: 1px solid #edf1f6;
}
.database-analytics-row > span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.database-backup-states .database-analytics-body { gap: 0; margin-top: 8px; }
.database-backup-states .database-analytics-row { min-height: 28px; padding: 4px 0; grid-template-columns: minmax(0, 1fr) 64px 151px 54px; gap: 8px; }
.database-success-dot { display: inline-grid; width: 18px; height: 18px; place-items: center; margin-right: 8px; border-radius: 50%; background: #08a75d; color: white; font-size: 12px; font-style: normal; }
.database-analytics-row > span:first-child {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.database-analytics-row .healthy,
.database-job-mark.succeeded { color: #078e50; }
.database-job-mark.failed, .database-job-mark.needs_attention, .database-job-failed { color: #d94343; }
.database-job-mark.queued, .database-job-mark.running, .database-job-pending { color: #bc7914; }
.database-job-mark { display: inline-grid; place-items: center; width: 18px; height: 18px; margin-right: 8px; border-radius: 50%; background: #edf4f1; font-style: normal; font-weight: 700; }
.database-distribution-legend .healthy-dot {
  color: #0a9d59;
}
.database-distribution .database-analytics-body {
  display: flex;
  align-items: center;
  justify-content: space-evenly;
  gap: 18px;
}
.database-distribution-ring {
  width: 136px;
  height: 136px;
  flex: none;
  border-radius: 50%;
  background: conic-gradient(#0da55d var(--healthy-percent), #1477ea var(--healthy-percent));
  display: grid;
  place-content: center;
  text-align: center;
  position: relative;
}
.database-distribution-ring.database-distribution-unmeasured { background: #e5ebf2; }
.database-distribution-ring::before {
  content: "";
  position: absolute;
  inset: 17px;
  border-radius: 50%;
  background: white;
}
.database-distribution-ring strong,
.database-distribution-ring small {
  position: relative;
}
.database-distribution-ring strong {
  font-size: 20px;
}
.database-distribution-ring small {
  color: #718098;
}
.database-distribution-legend {
  display: grid;
  gap: 15px;
  white-space: nowrap;
}
.database-distribution-legend span { display: flex; align-items: center; gap: 5px; }
.database-distribution-legend b { margin-left: auto; color: #34445b; font-weight: 500; }
.database-distribution-legend i {
  display: inline-block;
  width: 8px;
  height: 8px;
  margin-right: 7px;
  border-radius: 50%;
  background: #0da55d;
}
.database-distribution-legend .muted-dot { background: #b8c5d5; }
.database-distribution-legend .backup-dot { background: #2077e8; }
.database-summary {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}
.database-summary .panel-card {
  min-height: 126px;
  padding: 18px 18px 16px;
  display: grid;
  grid-template-columns: 60px minmax(0, 1fr);
  grid-template-rows: 60px auto;
  align-items: center;
  gap: 12px 22px;
}
.database-summary-main {
  display: grid;
  gap: 8px;
  min-width: 0;
}
.database-summary-footer {
  grid-column: 1 / -1;
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 4px 12px;
  min-width: 0;
  line-height: 18px;
}
.database-summary-footer b {
  margin-left: 4px;
  color: #08ad5b;
  font-weight: 500;
}
.database-summary-icon {
  width: 60px;
  height: 60px;
  border-radius: 11px;
  display: grid;
  place-items: center;
  flex: none;
  font-size: 26px;
}
.database-summary-icon img { width: 40px; height: 40px; object-fit: contain; }
.database-cylinder,
.database-warning { display: block; width: 34px; height: 34px; background: currentColor; }
.database-cylinder { mask: url("./assets/bootstrap-icons/database.svg") center / contain no-repeat; }
.database-warning { mask: url("./assets/bootstrap-icons/exclamation-triangle.svg") center / contain no-repeat; }
.database-type { display: inline-flex; align-items: center; gap: 8px; white-space: nowrap; }
.database-type img { width: 20px; height: 20px; object-fit: contain; }
.database-state { display: inline-flex; align-items: center; gap: 7px; white-space: nowrap; font-weight: 600; }
.database-state i { width: 9px; height: 9px; border-radius: 50%; background: currentColor; }
.database-state.success { color: #07824a; }
.database-state.danger { color: #d92d33; }
.database-state.warning { color: #a35312; }
.database-state.primary { color: #196bbd; }
.database-state.info { color: var(--el-text-color-secondary); }
.database-summary-icon.green {
  background: #e4f8ed;
  color: #008d7d;
}
.database-summary-icon.blue {
  background: #e7f2ff;
  color: #2387eb;
}
.database-summary-icon.purple {
  background: #f0e9ff;
  color: #8747e8;
}
.database-summary-icon.orange {
  background: #fff0e7;
  color: #f27621;
}
.database-summary small,
.database-summary-footer span {
  color: #52647f;
  font-size: 14px;
}
.database-summary strong {
  font-size: 32px;
  color: #10213a;
  line-height: 1;
}
.database-summary .panel-card:last-child strong { color: #f52e2e; }
.database-instance {
  display: flex;
  align-items: center;
  gap: 18px;
  padding: 24px;
  border-top: 1px solid #edf1ee;
}
.database-instance-main {
  display: grid;
  gap: 6px;
  flex: 1;
  min-width: 0;
}
.database-instance-main small,
.database-cell-small {
  display: block;
  color: #82968c;
  font-size: 12px;
  overflow-wrap: anywhere;
}
.database-instance-main .el-tag {
  justify-self: start;
}
.database-instance-main .database-instance-warning { color: var(--el-color-warning); line-height: 1.5; }
.database-actions {
  display: flex;
  gap: 8px;
  flex-shrink: 0;
}
.database-actions .el-button + .el-button {
  margin: 0;
}
.database-manager h2 {
  margin: 0 0 7px;
  font-size: 16px;
}
.database-manager .table-toolbar {
  gap: 16px;
}
.database-toolbar-controls { display: flex; align-items: center; gap: 9px; }
.database-toolbar-controls .el-input { width: 288px; }
.database-toolbar-controls .el-select { width: 108px; }
.database-toolbar-controls .el-button { margin: 0; }
.database-toolbar-controls .database-refresh { width: 36px; padding: 0; }
.database-summary-icon.red { background: #ffebeb; color: #e33636; }
.database-manager .database-items-section :deep(.el-table th.el-table__cell) { height: 34px; font-weight: 500; }
.database-items-table :deep(.el-checkbox .el-checkbox__inner) {
  width: 14px;
  height: 14px;
}
.database-items-table :deep(.el-checkbox:not(.is-disabled, .is-checked, .is-indeterminate) .el-checkbox__inner) {
  border-color: var(--el-text-color-placeholder);
}
.database-manager .database-items-section :deep(.el-table .cell) { padding: 0 8px; }
.database-manager .database-items-section :deep(.el-table .cell), .database-name { font-size: 14px; }
.database-manager .database-items-section .table-toolbar { min-height: 53px; padding: 8px 16px; }
.database-manager .database-items-section .table-toolbar h2 { margin: 0; font-size: 18px; line-height: 26px; }
.database-manager .database-items-section :deep(.el-table__body td.el-table__cell) { padding: 0; }
.database-manager :deep(.el-dialog) {
  max-width: calc(100vw - 28px);
}
.database-manager .el-alert {
  margin-bottom: 16px;
}
.database-mobile-list {
  display: none;
}
.database-download {
  display: inline-flex;
  align-items: center;
  padding: 8px 0;
  margin-right: 12px;
  font-size: 13px;
  color: var(--el-color-primary);
  text-decoration: none;
  white-space: nowrap;
}
.database-download:focus-visible {
  outline: 2px solid var(--el-color-primary);
  outline-offset: 3px;
}
.database-backup-actions {
  display: flex;
  align-items: center;
  flex-shrink: 0;
}
@media (max-width: 680px) {
  .database-table-footer { flex-wrap: wrap; justify-content: flex-start; padding: 10px 14px; gap: 10px; }
  .database-table-footer > div { flex-wrap: wrap; }
  .database-page-controls { width: 100%; justify-content: space-between; }
  .database-analytics { grid-template-columns: 1fr; }
  .database-analytics-heading { flex-wrap: wrap; }
  .database-chart-ticks { grid-template-columns: repeat(3, minmax(0, 1fr)) 0; }
  .database-chart-ticks span:nth-child(even) { display: none; }
  .database-backup-states .database-analytics-row { grid-template-columns: minmax(0, 1fr) 64px; gap: 4px 8px; padding: 7px 0; }
  .database-backup-states .database-analytics-row > span:nth-child(3) { grid-column: 1; }
  .database-backup-states .database-analytics-row > span:nth-child(4) { grid-column: 2; text-align: right; }
  .database-desktop-table {
    display: none;
  }
  :global(.database-row-menu.el-dropdown__popper) {
    display: none;
  }
  .database-mobile-list {
    display: block;
  }
  .database-mobile-item {
    display: grid;
    gap: 8px;
    padding: 18px 14px;
    border-top: 1px solid #edf1ee;
  }
  .database-mobile-item small {
    color: #82968c;
    font-size: 11px;
    overflow-wrap: anywhere;
  }
  .database-mobile-title {
    display: flex;
    justify-content: space-between;
    gap: 8px;
    align-items: center;
  }
  .database-mobile-title strong {
    font-size: 13px;
    overflow-wrap: anywhere;
    min-width: 0;
  }
  .database-mobile-name { display: flex; align-items: center; gap: 8px; min-width: 0; }
  .database-mobile-name .el-checkbox { flex: 0 0 auto; margin: 0; }
  .database-mobile-title > .el-tag { flex: 0 0 auto; }
  .database-mobile-buttons {
    display: flex;
    flex-wrap: wrap;
    gap: 7px;
    margin-top: 4px;
  }
  .database-mobile-buttons .el-button {
    margin: 0;
    padding: 7px 10px;
    font-size: 11px;
  }

  .database-summary {
    gap: 8px;
    grid-template-columns: 1fr;
  }
  .database-summary .panel-card {
    padding: 14px;
  }
  .database-summary small,
  .database-summary-footer span {
    font-size: 13px;
  }
  .database-summary strong {
    font-size: 23px;
  }
  .database-manager .table-toolbar {
    align-items: flex-start;
    flex-wrap: wrap;
  }
  .database-toolbar-controls { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) 36px; width: 100%; min-width: 0; }
  .database-toolbar-controls .el-input { grid-column: 1 / -1; width: 100%; min-width: 0; }
  .database-toolbar-controls .el-select { width: 100%; min-width: 0; }
  .database-instance {
    display: grid;
    grid-template-columns: 36px minmax(0, 1fr);
    padding: 18px 14px;
    gap: 12px;
  }
  .database-instance > .el-tag,
  .database-instance > .database-actions {
    grid-column: 2;
    justify-self: start;
  }
  .database-instance-main small {
    font-size: 11px;
  }
  .database-manager {
    gap: 18px;
  }
  .database-manager > .database-items-section {
    min-height: 0;
  }
}
</style>
