<script setup lang="ts">
import { computed, ref, watch, onBeforeUnmount } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { Plus, Refresh, Tickets } from "@element-plus/icons-vue";
import { formatPanelDateTime } from "./panelTime";
import RedisConfigurationDialog from "./RedisConfigurationDialog.vue";
import { menuPermissionIDs } from "./menuPermissions";

type API = <T>(path: string, method?: string, body?: unknown) => Promise<T>;
interface Runtime {
  id: string;
  family: string;
  version: string;
  status: string;
}
interface Instance {
  id: string;
  name: string;
  release_id: string;
  port: number;
  max_memory_mb: number;
  created_at: string;
  status: string;
  clients?: number;
  used_memory?: number;
  load?: {
    sampled_at: string;
    uptime_seconds: number; commands_per_second: number; total_commands: number;
    cache_hits: number; cache_misses: number; evicted_keys: number;
    resident_bytes?: number; fragmentation_ratio?: number; total_connections?: number; latest_fork_usec?: number;
    peak_memory_bytes?: number; rejected_connections?: number; expired_keys?: number;
  };
  logical_dbs?: { index: number; keys: number }[];
  auth_mode?: string;
  php_session_site_id?: string;
}
interface RedisCredentials { host: string; port: number; username: string; password: string; auth_mode: string }
interface KeysPage { db: number; cursor: string; keys: string[]; omitted: number }
interface KeyInfo { db: number; name: string; kind: string; ttl_seconds: number; size: number }
interface StreamPreviewEntry {
  id: string;
  field_count: number;
  fields: { name: string; value: string; truncated: boolean }[];
}
interface KeyPreview { db: number; name: string; kind: string; total: number; sampled: boolean; truncated: boolean; items: { name: string; value: string }[]; entries?: StreamPreviewEntry[] }
const props = defineProps<{ api: API; installed: Runtime[]; csrf: string; access: { role: string; menu_ids: string[]; site_ids?: string[] } | null }>();
const emit = defineEmits<{ changed: [] }>();
const viewportQuery = typeof window !== "undefined" && typeof window.matchMedia === "function" ? window.matchMedia("(max-width: 640px)") : undefined;
const compactViewport = ref(viewportQuery?.matches ?? false);
const updateCompactViewport = () => { compactViewport.value = viewportQuery?.matches ?? false; };
viewportQuery?.addEventListener("change", updateCompactViewport);
const drawer = ref(false),
  loading = ref(false),
  createOpen = ref(false),
  logsOpen = ref(false),
  logs = ref(""),
  logsInstance = ref<Instance>(),
  logsLoading = ref(false),
  logsError = ref(""),
  logsQuery = ref(""),
  keysOpen = ref(false),
  keysLoading = ref(false),
  keysInstance = ref<Instance | null>(null),
  keysDB = ref(0),
  keysPattern = ref("*"),
  keysCursor = ref("0"),
  keysList = ref<string[]>([]),
  keysOmitted = ref(0),
  keyInfo = ref<KeyInfo | null>(null),
  keyValue = ref<string | null>(null),
  keyValueLoading = ref(false),
  keyEditing = ref(false),
  keyDraft = ref(""),
  keyValueSaving = ref(false);
const filteredLogs = computed(() => {
  const query = logsQuery.value.trim().toLocaleLowerCase();
  return query ? logs.value.split("\n").filter(line => line.toLocaleLowerCase().includes(query)).join("\n") : logs.value;
});
const keyPreview = ref<KeyPreview | null>(null), keyPreviewLoading = ref(false);
const keyHashField = ref<string | null>(null), keyHashValue = ref<string | null>(null), keyHashDraft = ref(""), keyHashLoading = ref(false), keyHashSaving = ref(false), keyHashDeleting = ref(false);
const keyHashAdding = ref(false), keyHashNewField = ref(""), keyHashNewValue = ref(""), keyHashAddSaving = ref(false);
let hashFieldReadSequence = 0;
let keyInfoReadSequence = 0;
let keysLoadSequence = 0;
const instances = ref<Instance[]>([]);
const instanceQuery=ref(""),instanceFilter=ref("all")
const visibleInstances=computed(()=>instances.value.filter(row=>
  [row.name,row.release_id,row.id,String(row.port)].some(s=>s.toLowerCase().includes(instanceQuery.value.trim().toLowerCase())) &&
  (instanceFilter.value==="all" || instanceFilter.value===row.status ||
   instanceFilter.value==="session"&&!!row.php_session_site_id ||
   instanceFilter.value==="pressure"&&row.status==="running"&&row.max_memory_mb>0&&
   (row.used_memory??0)>=row.max_memory_mb*1048576*0.8)))
const loadOpen = ref(false), loadInstanceID = ref("");
const configurationInstance = ref<Instance>();
const loadInstance = computed(() => instances.value.find(item => item.id === loadInstanceID.value));
const credentialsOpen = ref(false), credentialsLoading = ref(false), credentials = ref<RedisCredentials | null>(null), credentialsName = ref("");
let credentialsSequence = 0, credentialsTimer: ReturnType<typeof setTimeout> | null = null;
function clearCredentials() {
  credentialsSequence++;
  if (credentialsTimer !== null) clearTimeout(credentialsTimer);
  credentialsTimer = null;
  if (credentials.value) credentials.value.password = "";
  credentials.value = null; credentialsName.value = ""; credentialsOpen.value = false; credentialsLoading.value = false;
}
interface RedisPersistence {
  instance_id: string;
  last_snapshot: number;
  snapshot_duration_seconds: number;
  changes_since_last_save: number;
  snapshot_running: boolean;
  snapshot_status: "ok" | "err";
  aof_enabled: boolean;
  aof_rewrite_running: boolean;
  aof_rewrite_scheduled: boolean;
  aof_write_status: "ok" | "err";
  aof_replay_safe?: boolean;
}
const persistenceInstance = ref<Instance | null>(null);
const persistence = ref<RedisPersistence | null>(null);
const persistenceOpen = ref(false);
const persistenceBusy = ref(false);
const persistenceError = ref("");
const persistenceNotice = ref("");
const persistenceConfirm = ref(false);
let persistenceSequence = 0;
const canManagePersistence = () => canReadCredentials() && !props.access?.site_ids?.length;
const canCreatePHPSession = () => canManagePersistence() && props.access?.menu_ids.length === menuPermissionIDs.length;
function resetPersistence() {
  persistenceSequence++;
  persistenceInstance.value = null;
  persistence.value = null;
  persistenceBusy.value = false;
  persistenceError.value = "";
  persistenceNotice.value = "";
  persistenceConfirm.value = false;
}
watch(persistenceOpen, visible => { if (!visible) resetPersistence(); }, { flush: "sync" });
function openPersistence(item: Instance) {
  if (!canManagePersistence() || item.status !== "running" || item.auth_mode !== "acl-password-v2") return;
  resetPersistence();
  persistenceInstance.value = item;
  persistenceOpen.value = true;
  void updatePersistence();
}
async function updatePersistence(create = false) {
  const item = persistenceInstance.value;
  if (!item || persistenceBusy.value || !canManagePersistence() || !persistenceOpen.value) return;
  if (create && persistence.value?.aof_replay_safe !== true) return;
  const token = managerToken(), sequence = ++persistenceSequence;
  const current = () => managerCurrent(token) && persistenceOpen.value && sequence === persistenceSequence;
  const endpoint = `/redis/instances/${item.id}/persistence`;
  persistenceBusy.value = true;
  persistenceError.value = "";
  persistenceConfirm.value = false;
  if (create) persistenceNotice.value = "请求结果待核对，请刷新持久化状态。";
  try {
    if (create) {
      const pending = await props.api<{ instance_id: string }>(endpoint, "POST", { confirm_id: item.id });
      if (!current()) return;
      if (pending.instance_id !== item.id) throw new Error("Redis 快照结果与实例不一致");
      persistenceNotice.value = "后台快照已启动。刷新状态可查看保存结果。";
    }
    const out = await props.api<RedisPersistence>(endpoint);
    if (!current()) return;
    if (out.instance_id !== item.id) throw new Error("Redis 持久化状态与实例不一致");
    persistence.value = out;
    if (!create) persistenceNotice.value = "";
  } catch (error) {
    if (current()) {
      persistence.value = null;
      persistenceError.value = error instanceof Error ? error.message : "读取 Redis 持久化状态失败";
    }
  } finally {
    if (current()) persistenceBusy.value = false;
  }
}
async function repairAOFReplay() {
  const item = persistenceInstance.value;
  if (!item || persistenceBusy.value || persistence.value?.aof_replay_safe !== false || !canManagePersistence() || !persistenceOpen.value) return;
  const token = managerToken(), sequence = ++persistenceSequence;
  const current = () => managerCurrent(token) && persistenceOpen.value && sequence === persistenceSequence;
  persistenceBusy.value = true;
  persistenceError.value = "";
  persistenceConfirm.value = false;
  persistenceNotice.value = "正在重启并应用修复。连接会短暂中断；请求结果未确认时请先刷新状态。";
  try {
    await props.api(`/redis/instances/${item.id}/restart`, "POST", {});
    if (!current()) return;
    await refresh();
    if (!current()) return;
    persistenceBusy.value = false;
    await updatePersistence();
    if (managerCurrent(token)) emit("changed");
  } catch (error) {
    if (current()) persistenceError.value = error instanceof Error ? error.message : "修复结果待核对，请刷新状态";
  } finally {
    if (current()) persistenceBusy.value = false;
  }
}
const canReadCredentials = () => props.access?.role === "admin" && props.access.menu_ids.includes("databases") && Boolean(props.csrf);
async function showCredentials(item: Instance) {
  if (!canReadCredentials() || !drawer.value || item.php_session_site_id || item.auth_mode !== "acl-password-v2") return;
  clearCredentials();
  const token = managerToken(), sequence = ++credentialsSequence;
  credentialsLoading.value = true;
  try {
    const out = await props.api<RedisCredentials>(`/redis/instances/${item.id}/credentials`, "POST", {});
    if (!managerCurrent(token) || !drawer.value || sequence !== credentialsSequence || !canReadCredentials()) { out.password = ""; return; }
    if (out.host !== "127.0.0.1" || out.port !== item.port || out.username !== `app-${item.id.slice(0, 12)}` || out.auth_mode !== "acl-password-v2" || !/^[a-f0-9]{64}$/.test(out.password)) { out.password = ""; throw new Error("Redis 应用凭据格式无效"); }
    credentials.value = out; credentialsName.value = item.name; credentialsOpen.value = true;
    credentialsTimer = setTimeout(clearCredentials, 60_000);
  } catch (error) {
    if (managerCurrent(token) && drawer.value && sequence === credentialsSequence) ElMessage.error(error instanceof Error ? error.message : "读取 Redis 应用凭据失败");
  } finally {
    if (managerCurrent(token) && sequence === credentialsSequence) credentialsLoading.value = false;
  }
}
watch(credentialsOpen, visible => { if (!visible) clearCredentials(); }, { flush: "sync" });
function concealCredentialsOnVisibility() { if (typeof document !== "undefined" && document.hidden) clearCredentials(); }
if (typeof window !== "undefined") window.addEventListener("pagehide", clearCredentials);
if (typeof document !== "undefined") document.addEventListener("visibilitychange", concealCredentialsOnVisibility);
interface RedisWebsite { id: string; name: string; domain: string; php_version_id: string; status: string }
const sessionSiteChoices = ref<RedisWebsite[]>([]);
const sessionSiteLoading = ref(false);
const sessionSiteError = ref("");
const form = ref({ name: "", release_id: "", port: 16379, max_memory_mb: 128, php_session_site_id: "" });
let managerEpoch = 0, keysEpoch = 0, managerAlive = true, resetting = false, refreshSequence = 0, logSequence = 0;
const authority = () => JSON.stringify([props.csrf, props.access]);
const canManage = () => Boolean(props.csrf) && Boolean(props.access?.menu_ids.some(id => id === "databases" || id === "runtimes"));
function managerToken() { return { epoch: managerEpoch, authority: authority() }; }
function managerCurrent(token: ReturnType<typeof managerToken>) { return managerAlive && canManage() && token.epoch === managerEpoch && token.authority === authority(); }
function keysToken() { return { manager: managerToken(), epoch: keysEpoch, instance: keysInstance.value?.id, db: keysDB.value }; }
function keysContextCurrent(token: ReturnType<typeof keysToken>) { return managerCurrent(token.manager) && keysOpen.value && drawer.value && token.instance === keysInstance.value?.id && token.db === keysDB.value; }
function keysCurrent(token: ReturnType<typeof keysToken>) { return keysContextCurrent(token) && token.epoch === keysEpoch; }
function resetKeyDetails() {
  keysEpoch++; keyInfoReadSequence++; hashFieldReadSequence++;
  keyInfo.value = null; keyValue.value = null; keyPreview.value = null; keyDraft.value = ""; keyEditing.value = false;
  keyHashField.value = null; keyHashValue.value = null; keyHashDraft.value = ""; keyHashNewField.value = ""; keyHashNewValue.value = ""; keyHashAdding.value = false;
  keyValueLoading.value = false; keyValueSaving.value = false; keyPreviewLoading.value = false; keyHashLoading.value = false; keyHashSaving.value = false; keyHashDeleting.value = false; keyHashAddSaving.value = false;
}
function resetKeys() { keysLoadSequence++; resetKeyDetails(); keysList.value = []; keysCursor.value = "0"; keysOmitted.value = 0; keysLoading.value = false; }
function resetManager() {
  sessionSiteChoices.value = [];
  sessionSiteLoading.value = false;
  sessionSiteError.value = "";
  if (resetting) return;
  resetting = true;
  try { managerEpoch++; refreshSequence++; logSequence++; clearCredentials(); persistenceOpen.value = false; resetPersistence(); resetKeys(); drawer.value = false; keysOpen.value = false; keysInstance.value = null; logsOpen.value = false; logs.value = ""; instances.value = []; createOpen.value = false; loading.value = false; form.value = { name: "", release_id: "", port: 16379, max_memory_mb: 128, php_session_site_id: "" };
    loadOpen.value = false; loadInstanceID.value = ""; configurationInstance.value = undefined;
  }
  finally { resetting = false; }
}
watch(() => [props.csrf, JSON.stringify(props.access)], resetManager, { flush: "sync" });
watch(drawer, visible => { if (!visible) resetManager(); }, { flush: "sync" });
watch(() => [keysOpen.value, keysInstance.value?.id, keysDB.value], () => { if (!resetting) resetKeys(); }, { flush: "sync" });
watch(logsOpen, visible => {
  if (visible) return;
  logSequence++;
  logsInstance.value = undefined;
  logs.value = "";
  logsQuery.value = "";
  logsError.value = "";
  logsLoading.value = false;
}, { flush: "sync" });
onBeforeUnmount(() => {
  viewportQuery?.removeEventListener("change", updateCompactViewport);
  managerAlive = false; resetManager();
  if (typeof window !== "undefined") window.removeEventListener("pagehide", clearCredentials);
  if (typeof document !== "undefined") document.removeEventListener("visibilitychange", concealCredentialsOnVisibility);
});
const releases = computed(() =>
  props.installed.filter(
    (r) => r.family === "redis" && r.status === "installed",
  ),
);
const running = computed(
  () => instances.value.filter((item) => item.status === "running").length,
);
const memory = (bytes?: number) =>
  bytes === undefined || !Number.isSafeInteger(bytes) || bytes < 0 ? "待核对" : bytes < 1024 * 1024
    ? `${Math.round(bytes / 1024)} KB`
    : `${(bytes / 1024 / 1024).toFixed(1)} MB`;
const loadNumber = (value?: number) => typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value.toLocaleString("zh-CN") : "待核对";

function hitRate(load: NonNullable<Instance["load"]>) {
  const { cache_hits: hits, cache_misses: misses } = load;
  if (!Number.isSafeInteger(hits) || !Number.isSafeInteger(misses) || hits < 0 || misses < 0) return "待核对";
  const total = hits + misses;
  if (!total) return "暂无键查询";
  return (hits / total).toLocaleString("zh-CN", { style: "percent", maximumFractionDigits: 2 });
}

function openLoad(item: Instance) {
  if (!managerCurrent(managerToken()) || !drawer.value) return;
  loadInstanceID.value = item.id;
  loadOpen.value = true;
  void refresh();
}

async function refresh() {
  const token = managerToken(), sequence = ++refreshSequence;
  if (!managerCurrent(token)) return;
  loading.value = true;
  try {
    const result = (
      await props.api<{ instances: Instance[] }>("/redis/instances")
    ).instances;
    if (managerCurrent(token) && sequence === refreshSequence) instances.value = result;
  } catch (e) {
    if (managerCurrent(token) && sequence === refreshSequence) ElMessage.error(e instanceof Error ? e.message : "读取 Redis 实例失败");
  } finally {
    if (managerCurrent(token) && sequence === refreshSequence) loading.value = false;
  }
}
async function open(instanceID?: string, db = 0) {
  const token = managerToken();
  if (!managerCurrent(token)) return;
  instanceQuery.value="";instanceFilter.value="all";drawer.value = true;
  await refresh();
  if (!managerCurrent(token) || !drawer.value) return;
  if (instanceID) {
    const item = instances.value.find((value) => value.id === instanceID);
    if (item) await showKeys(item, db);
  }
}
async function showKeys(item: Instance, db = 0) {
  if (!managerCurrent(managerToken()) || !drawer.value) return;
  if (item.status !== "running") { ElMessage.warning("请先启动 Redis 实例"); return; }
  keysInstance.value = item;
  keysDB.value = db;
  keysPattern.value = "*";
  keysCursor.value = "0";
  keysList.value = [];
  keyInfo.value = null;
  keyValue.value = null;
  keyPreview.value = null;
  keyHashField.value = null;
  keyHashValue.value = null;
  keyHashAdding.value = false;
  hashFieldReadSequence++;
  keyInfoReadSequence++;
  keysLoadSequence++;
  keysLoading.value = false;
  keyHashLoading.value = false;
  keyEditing.value = false;
  keysOpen.value = true;
  await loadKeys(false);
}
async function loadKeys(next: boolean) {
  const item = keysInstance.value, db = keysDB.value;
  if (!item) return;
  const sequence = ++keysLoadSequence;
  const cursor = next ? keysCursor.value : "0";
  const pattern = keysPattern.value.trim() || "*";
  if (!next) resetKeyDetails();
  const token = keysToken();
  if (!keysCurrent(token)) return;
  keysLoading.value = true;
  if (!next) {
    keysList.value = [];
    keysCursor.value = "0";
    keysOmitted.value = 0;
    keyInfo.value = null;
    keyValue.value = null;
    keyPreview.value = null;
    keyEditing.value = false;
    keyHashField.value = null;
    keyHashValue.value = null;
    keyHashAdding.value = false;
    hashFieldReadSequence++;
    keyInfoReadSequence++;
    keyHashLoading.value = false;
  }
  try {
    const page = await props.api<KeysPage>(`/redis/instances/${item.id}/keys?db=${db}&cursor=${encodeURIComponent(cursor)}&pattern=${encodeURIComponent(pattern)}`);
    if (!keysCurrent(token) || sequence !== keysLoadSequence || keysInstance.value?.id !== item.id || keysDB.value !== db) return;
    keysCursor.value = page.cursor;
    keysOmitted.value = page.omitted;
    keysList.value = next ? [...new Set([...keysList.value, ...page.keys])].slice(0, 500) : page.keys;
  } catch (e) { if (sequence === keysLoadSequence) ElMessage.error(e instanceof Error ? e.message : "读取 Redis 键失败"); }
  finally { if (sequence === keysLoadSequence) keysLoading.value = false; }
}
async function showKeyInfo(name: string) {
  if (!drawer.value || !keysOpen.value) return;
  resetKeyDetails();
  const token = keysToken();
  const item = keysInstance.value, db = keysDB.value;
  if (!item) return;
  const sequence = ++keyInfoReadSequence;
  keyInfo.value = null;
  keyValue.value = null;
  keyPreview.value = null;
  keyHashField.value = null;
  keyHashValue.value = null;
  keyHashAdding.value = false;
  hashFieldReadSequence++;
  keyHashLoading.value = false;
  keyEditing.value = false;
  try {
    const info = await props.api<KeyInfo>(`/redis/instances/${item.id}/keys/info?db=${db}&name=${encodeURIComponent(name)}`);
    if (keysCurrent(token) && sequence === keyInfoReadSequence && keysInstance.value?.id === item.id && keysDB.value === db && info.name === name) keyInfo.value = info;
  } catch (e) { if (sequence === keyInfoReadSequence) ElMessage.error(e instanceof Error ? e.message : "读取 Redis 键详情失败"); }
}
async function saveKeyValue() {
  const token = keysToken();
  if (!keysCurrent(token)) return;
  const item = keysInstance.value, selected = keyInfo.value, oldValue = keyValue.value;
  if (!item || !selected || oldValue === null) return;
  const draft = keyDraft.value;
  if (new TextEncoder().encode(draft).length > 4096) { ElMessage.error("文本内容不能超过 4 KiB"); return; }
  keyValueSaving.value = true;
  try {
    await props.api(`/redis/instances/${item.id}/keys/value`, "PUT", { db: selected.db, name: selected.name, old_value: oldValue, value: draft });
    if (!keysCurrent(token)) return;
    if (keysInstance.value?.id === item.id && keysDB.value === selected.db && keyInfo.value === selected) {
      keyValue.value = draft;
      keyEditing.value = false;
      keyInfo.value = { ...selected, size: new TextEncoder().encode(draft).length };
    }
    ElMessage.success("Redis 文本键已更新，原有效期已保留");
  } catch (e) { if (keysCurrent(token)) ElMessage.error(e instanceof Error ? e.message : "更新 Redis 键失败"); }
  finally { if (keysCurrent(token)) keyValueSaving.value = false; }
}
async function setKeyTTL() {
  const token = keysToken();
  if (!keysCurrent(token)) return;
  const item = keysInstance.value, selected = keyInfo.value;
  if (!item || !selected) return;
  try {
    const prompt = await ElMessageBox.prompt(
      `为 ${selected.name} 设置有效期（秒）。输入 0 表示永久保留，最长 365 天。`,
      "设置 Redis 键有效期",
      { inputValue: String(Math.max(0, selected.ttl_seconds)), inputValidator: (value: string) => /^(0|[1-9]\d*)$/.test(value) && Number(value) <= 31536000 || "请输入 0–31536000 秒", confirmButtonText: "保存有效期", cancelButtonText: "取消" },
    );
    if (!keysCurrent(token) || keyInfo.value !== selected) return;
    const seconds = Number(prompt.value);
    await props.api(`/redis/instances/${item.id}/keys/ttl`, "PUT", { db: selected.db, name: selected.name, ttl_seconds: seconds === 0 ? -1 : seconds });
    if (!keysCurrent(token) || keyInfo.value !== selected) return;
    if (keysInstance.value?.id === item.id && keysDB.value === selected.db && keyInfo.value === selected) await showKeyInfo(selected.name);
    if (!keysContextCurrent(token) || keyInfo.value?.name !== selected.name) return;
    ElMessage.success("Redis 键有效期已更新");
  } catch (e) { if (keysCurrent(token) && e instanceof Error) ElMessage.error(e.message); }
}
async function loadKeyValue() {
  const token = keysToken();
  if (!keysCurrent(token)) return;
  const item = keysInstance.value, selected = keyInfo.value;
  if (!item || !selected || selected.kind !== "string") return;
  keyValueLoading.value = true;
  try {
    const out = await props.api<{ value: string }>(`/redis/instances/${item.id}/keys/value?db=${selected.db}&name=${encodeURIComponent(selected.name)}`);
    if (keysCurrent(token) && keysInstance.value?.id === item.id && keyInfo.value === selected && keysDB.value === selected.db) keyValue.value = out.value;
  } catch (e) { if (keysCurrent(token)) ElMessage.error(e instanceof Error ? e.message : "读取键内容失败"); }
  finally { if (keysCurrent(token)) keyValueLoading.value = false; }
}
async function loadKeyPreview() {
  const token = keysToken();
  if (!keysCurrent(token)) return;
  const item = keysInstance.value, selected = keyInfo.value;
  if (!item || !selected || !["hash", "list", "set", "zset", "stream"].includes(selected.kind)) return;
  keyPreviewLoading.value = true;
  try {
    const out = await props.api<KeyPreview>(`/redis/instances/${item.id}/keys/preview?db=${selected.db}&name=${encodeURIComponent(selected.name)}`);
    if (!keysCurrent(token) || keysInstance.value?.id !== item.id || keyInfo.value !== selected || keysDB.value !== selected.db) return;
    if (out.kind !== selected.kind) throw new Error("Redis 键类型已变化，请重新选择该键");
    keyPreview.value = out;
  } catch (e) { if (keysCurrent(token)) ElMessage.error(e instanceof Error ? e.message : "读取键预览失败"); }
  finally { if (keysCurrent(token)) keyPreviewLoading.value = false; }
}
function canEditHashField(field: string) {
  return field !== "[二进制内容]" && new TextEncoder().encode(field).length > 0 && new TextEncoder().encode(field).length < 512;
}
async function editHashField(field: string) {
  const token = keysToken();
  if (!keysCurrent(token)) return;
  const item = keysInstance.value, selected = keyInfo.value;
  if (!item || !selected || selected.kind !== "hash" || !canEditHashField(field)) return;
  keyHashField.value = null;
  keyHashValue.value = null;
  const sequence = ++hashFieldReadSequence;
  keyHashLoading.value = true;
  try {
    const out = await props.api<{ value: string }>(`/redis/instances/${item.id}/keys/hash-field?db=${selected.db}&name=${encodeURIComponent(selected.name)}&field=${encodeURIComponent(field)}`);
    if (!keysCurrent(token) || sequence !== hashFieldReadSequence || keysInstance.value?.id !== item.id || keyInfo.value !== selected || keysDB.value !== selected.db) return;
    keyHashField.value = field;
    keyHashValue.value = out.value;
    keyHashDraft.value = out.value;
  } catch (e) { if (sequence === hashFieldReadSequence) ElMessage.error(e instanceof Error ? e.message : "读取哈希字段失败"); }
  finally { if (sequence === hashFieldReadSequence) keyHashLoading.value = false; }
}
async function saveHashField() {
  const token = keysToken();
  if (!keysCurrent(token)) return;
  const item = keysInstance.value, selected = keyInfo.value, field = keyHashField.value, oldValue = keyHashValue.value;
  if (!item || !selected || !field || oldValue === null) return;
  const draft = keyHashDraft.value;
  if (new TextEncoder().encode(draft).length > 4096) { ElMessage.error("字段内容不能超过 4 KiB"); return; }
  keyHashSaving.value = true;
  try {
    await props.api(`/redis/instances/${item.id}/keys/hash-field`, "PUT", { db: selected.db, name: selected.name, field, old_value: oldValue, value: draft });
    if (!keysCurrent(token) || keyInfo.value !== selected) return;
    if (keysInstance.value?.id === item.id && keyInfo.value === selected && keysDB.value === selected.db && keyHashField.value === field) {
      keyHashValue.value = draft;
      await loadKeyPreview();
    }
    if (!keysCurrent(token)) return;
    ElMessage.success("哈希字段已更新，键有效期保持不变");
  } catch (e) { if (keysCurrent(token)) ElMessage.error(e instanceof Error ? e.message : "更新哈希字段失败"); }
  finally { if (keysCurrent(token)) keyHashSaving.value = false; }
}
async function removeHashField() {
  const token = keysToken();
  if (!keysCurrent(token)) return;
  const item = keysInstance.value, selected = keyInfo.value, field = keyHashField.value, oldValue = keyHashValue.value;
  if (!item || !selected || !field || oldValue === null) return;
  try {
    const confirmation = await ElMessageBox.prompt(`从 ${selected.name} 删除字段 ${field}。请输入完整字段名确认。`, "删除 Redis 哈希字段", { type: "warning", inputPlaceholder: field, confirmButtonText: "删除字段", cancelButtonText: "取消" });
    if (!keysCurrent(token) || keyInfo.value !== selected || keyHashField.value !== field) return;
    if (confirmation.value !== field) { ElMessage.error("字段名不匹配，未执行删除"); return; }
    keyHashDeleting.value = true;
    const result = await props.api<{ key_exists: boolean }>(`/redis/instances/${item.id}/keys/hash-field`, "DELETE", { db: selected.db, name: selected.name, field, old_value: oldValue, confirm_field: confirmation.value });
    if (!keysCurrent(token) || keyInfo.value !== selected) return;
    if (keysInstance.value?.id === item.id && keyInfo.value === selected && keysDB.value === selected.db) {
      keyHashField.value = null;
      keyHashValue.value = null;
      if (result.key_exists) { await showKeyInfo(selected.name); if (!keysContextCurrent(token) || keyInfo.value?.name !== selected.name) return; await loadKeyPreview(); }
      else { keysList.value = keysList.value.filter(name => name !== selected.name); keyInfo.value = null; keyPreview.value = null; }
    }
    if (!keysContextCurrent(token)) return;
    await refresh();
    if (!keysContextCurrent(token)) return;
    emit("changed");
    ElMessage.success("Redis 哈希字段已删除");
  } catch (e) { if (keysCurrent(token) && e instanceof Error) ElMessage.error(e.message); }
  finally { if (keysCurrent(token)) keyHashDeleting.value = false; }
}
async function addHashField() {
  const token = keysToken();
  if (!keysCurrent(token)) return;
  const item = keysInstance.value, selected = keyInfo.value;
  const field = keyHashNewField.value, value = keyHashNewValue.value;
  if (!item || !selected || selected.kind !== "hash") return;
  if (!field.trim() || !canEditHashField(field) || new TextEncoder().encode(value).length > 4096) { ElMessage.error("字段名需小于 512 字节，内容最多 4 KiB"); return; }
  keyHashAddSaving.value = true;
  try {
    await props.api(`/redis/instances/${item.id}/keys/hash-field`, "POST", { db: selected.db, name: selected.name, field, value });
    if (!keysCurrent(token) || keyInfo.value !== selected) return;
    if (keysInstance.value?.id === item.id && keyInfo.value === selected && keysDB.value === selected.db) {
      keyHashAdding.value = false;
      keyHashNewField.value = "";
      keyHashNewValue.value = "";
      await showKeyInfo(selected.name);
      if (!keysContextCurrent(token) || keyInfo.value?.name !== selected.name) return;
      await loadKeyPreview();
    }
    if (!keysContextCurrent(token)) return;
    await refresh();
    if (!keysContextCurrent(token)) return;
    emit("changed");
    ElMessage.success("Redis 哈希字段已添加");
  } catch (e) { if (keysCurrent(token)) ElMessage.error(e instanceof Error ? e.message : "添加哈希字段失败"); }
  finally { if (keysCurrent(token)) keyHashAddSaving.value = false; }
}
async function removeKey() {
  const token = keysToken();
  if (!keysCurrent(token)) return;
  const item = keysInstance.value, selected = keyInfo.value;
  if (!item || !selected) return;
  try {
    const confirmation = await ElMessageBox.prompt(
      `将从 ${item.name} 的 db${selected.db} 永久删除此键。请输入完整键名 ${selected.name}`,
      "删除 Redis 键",
      { type: "warning", confirmButtonText: "删除此键", cancelButtonText: "取消", inputPlaceholder: selected.name },
    );
    if (!keysCurrent(token) || keyInfo.value !== selected) return;
    if (confirmation.value !== selected.name) { ElMessage.error("键名不匹配，未执行删除"); return; }
    await props.api(`/redis/instances/${item.id}/keys`, "DELETE", { db: selected.db, name: selected.name, confirm_name: confirmation.value });
    if (!keysCurrent(token) || keyInfo.value !== selected) return;
    keysList.value = keysList.value.filter(name => name !== selected.name);
    keyInfo.value = null;
    keyValue.value = null;
    keyEditing.value = false;
    ElMessage.success("Redis 键已删除");
    await refresh();
    if (!keysContextCurrent(token)) return;
    emit("changed");
  } catch (e) {
    if (e instanceof Error) ElMessage.error(e.message);
  }
}
async function readSessionSiteChoices() {
  const token = managerToken();
  sessionSiteChoices.value = [];
  sessionSiteError.value = "";
  sessionSiteLoading.value = true;
  try {
    const rows = await props.api<RedisWebsite[]>("/sites");
    if (!managerCurrent(token) || !createOpen.value) return;
    if (!Array.isArray(rows)) throw new Error("网站清单无法核对");
    sessionSiteChoices.value = rows.filter(row => /^[a-f0-9]{32}$/.test(row.id) &&
      row.php_version_id && ["running", "stopped"].includes(row.status) &&
      !instances.value.some(item => item.php_session_site_id === row.id));
  } catch (e) {
    if (managerCurrent(token) && createOpen.value) sessionSiteError.value = e instanceof Error ? e.message : "网站清单读取失败";
  } finally {
    if (managerCurrent(token)) sessionSiteLoading.value = false;
  }
}
function create() {
  if (!managerCurrent(managerToken()) || !drawer.value) return;
  if (!releases.value.length) {
    ElMessage.warning("请先安装 Redis 运行环境");
    return;
  }
  const used = new Set(instances.value.map((item) => item.port));
  let port = 16379;
  while (used.has(port) && port <= 16999) port++;
  form.value = {
    name: "",
    release_id: releases.value.at(-1)?.id || releases.value[0].id,
    port,
    max_memory_mb: 128,
    php_session_site_id: "",
  };
  createOpen.value = true;
  if (canCreatePHPSession()) void readSessionSiteChoices();
}
async function submit() {
  const token = managerToken();
  if (!managerCurrent(token) || !createOpen.value) return;
  if (!form.value.name.trim()) {
    ElMessage.warning("请输入实例名称");
    return;
  }
  loading.value = true;
  try {
    await props.api("/redis/instances", "POST", {
      ...form.value,
      name: form.value.name.trim(),
      port: form.value.php_session_site_id ? 0 : form.value.port,
    });
    if (!managerCurrent(token)) return;
    createOpen.value = false;
    ElMessage.success("Redis 实例已创建并通过 PING");
    await refresh();
    if (!managerCurrent(token)) return;
    emit("changed");
  } catch (e) {
    if (managerCurrent(token)) ElMessage.error(e instanceof Error ? e.message : "创建失败");
  } finally {
    if (managerCurrent(token)) loading.value = false;
  }
}
async function action(item: Instance, value: "start" | "stop" | "restart") {
  const token = managerToken();
  if (!managerCurrent(token) || !drawer.value) return;
  try {
    await props.api(`/redis/instances/${item.id}/${value}`, "POST", {});
    if (!managerCurrent(token)) return;
    ElMessage.success("实例状态已更新");
    await refresh();
    if (!managerCurrent(token)) return;
    emit("changed");
  } catch (e) {
    if (managerCurrent(token)) ElMessage.error(e instanceof Error ? e.message : "操作失败");
  }
}
async function showLogs(item: Instance) {
  const token = managerToken();
  if (!managerCurrent(token) || !drawer.value) return;
  const sequence = ++logSequence;
  const current = () => managerCurrent(token) && drawer.value && logsOpen.value && sequence === logSequence;
  if (logsInstance.value?.id !== item.id) logsQuery.value = "";
  logsInstance.value = item;
  logs.value = "";
  logsError.value = "";
  logsLoading.value = true;
  logsOpen.value = true;
  try {
    const { content } = await props.api<{ content: string }>(`/redis/instances/${item.id}/logs`);
    if (!current()) return;
    if (typeof content !== "string") throw new Error("服务日志返回格式无效");
    logs.value = content;
  } catch (cause) {
    if (current()) logsError.value = cause instanceof Error ? cause.message : "读取服务日志失败";
  } finally {
    if (current()) logsLoading.value = false;
  }
}
async function remove(item: Instance) {
  const token = managerToken();
  if (!managerCurrent(token) || !drawer.value) return;
  try {
    const name = await ElMessageBox.prompt(
      `将停止实例并永久删除数据目录。请输入实例名称 ${item.name}`,
      "删除 Redis 实例",
      {
        confirmButtonText: "永久删除",
        cancelButtonText: "取消",
        inputPlaceholder: item.name,
        type: "warning",
      },
    );
    if (!managerCurrent(token) || !drawer.value) return;
    await props.api(`/redis/instances/${item.id}`, "DELETE", {
      confirm_name: name.value,
    });
    if (!managerCurrent(token)) return;
    ElMessage.success("Redis 实例与数据已删除");
    await refresh();
    if (!managerCurrent(token)) return;
    emit("changed");
  } catch (e) {
    if (e instanceof Error) ElMessage.error(e.message);
  }
}
defineExpose({ open, refresh });
</script>

<template>
  <el-drawer
    v-model="drawer"
    title="Redis 实例管理"
    size="min(900px, 100vw)"
    class="redis-drawer app-management-surface"
  >
    <div class="redis-summary">
      <div>
        <small>实例总数</small><strong>{{ instances.length }}</strong>
      </div>
      <div>
        <small>运行中</small><strong class="green">{{ running }}</strong>
      </div>
      <div>
        <small>版本数量</small><strong>{{ releases.length }}</strong>
      </div>
      <div class="redis-actions">
        <el-button :icon="Refresh" @click="refresh">刷新</el-button
        ><el-button
          type="primary"
          :icon="Plus"
          :disabled="!releases.length"
          @click="create"
          >创建实例</el-button
        >
      </div>
    </div>
    <div class="redis-instance-filters">
      <el-input v-model="instanceQuery" style="width:min(260px,100%)" placeholder="实例、版本或端口" aria-label="搜索 Redis 实例" clearable/>
      <el-select v-model="instanceFilter" style="width:165px" aria-label="Redis 实例筛选">
        <el-option v-for="m in [['all','全部实例'],['running','运行中'],['stopped','已停止'],['session','PHP 会话'],['pressure','内存使用 ≥ 80%']]" :key="m[0]" :value="m[0]" :label="m[1]"/>
      </el-select>
    </div>
    <el-table
      v-loading="loading"
      :data="visibleInstances"
      :empty-text="instances.length?'暂无匹配实例':'尚未创建 Redis 实例'"
      class="redis-table"
    >
      <el-table-column label="实例" min-width="150"
        ><template #default="{ row }"
          ><strong>{{ row.name }}</strong
          ><small>{{ row.id.slice(0, 8) }}</small></template
        ></el-table-column
      >
      <el-table-column label="版本" min-width="110"
        ><template #default="{ row }"
          >Redis {{ row.release_id.replace("redis-", "") }}</template
        ></el-table-column
      >
      <el-table-column label="本机地址" min-width="145"
        ><template #default="{ row }"
          >{{ row.php_session_site_id ? "网站专用 Unix 套接字" : "127.0.0.1:" + row.port }}</template
        ></el-table-column
      >
      <el-table-column label="内存" min-width="115"
        ><template #default="{ row }"
          ><template v-if="row.status === 'running'">{{ memory(row.used_memory) }} / {{ row.max_memory_mb }} MiB</template>
          <span v-else>—</span></template
        ></el-table-column
      >
      <el-table-column label="命令/秒" width="100" prop="load.commands_per_second" sortable>
        <template #default="{row}">{{row.status==='running'&&row.load?loadNumber(row.load.commands_per_second):'—'}}</template>
      </el-table-column>
      <el-table-column label="命中率" width="115">
        <template #default="{row}">{{row.status==='running'&&row.load?hitRate(row.load):'—'}}</template>
      </el-table-column>
      <el-table-column label="连接" width="75">
        <template #default="{ row }">{{ loadNumber(row.clients) }}</template>
      </el-table-column>
      <el-table-column label="认证" min-width="155"><template #default="{ row }"><el-tag :type="row.auth_mode === 'acl-password-v2' ? 'success' : 'warning'">{{ row.auth_mode === 'acl-password-v2' ? 'ACL · 管理对端验真' : row.auth_mode === 'acl-password-v1' ? '旧 ACL · 需安全迁移' : '旧实例 · 未认证' }}</el-tag></template></el-table-column>
      <el-table-column label="状态" width="95"
        ><template #default="{ row }"
          ><el-tag
            :type="
              row.status === 'running'
                ? 'success'
                : row.status === 'stopped'
                  ? 'info'
                  : 'danger'
            "
            >{{
              row.status === "running"
                ? "运行中"
                : row.status === "stopped"
                  ? "已停止"
                  : "需核对"
            }}</el-tag
          ></template
        ></el-table-column
      >
      <el-table-column label="操作" min-width="390" :fixed="compactViewport ? undefined : 'right'"
        ><template #default="{ row }"
          ><el-button
            link
            type="primary"
            @click="action(row, row.status === 'running' ? 'stop' : 'start')"
            >{{ row.status === "running" ? "停止" : "启动" }}</el-button
          ><el-button
            link
            type="primary"
            :disabled="row.status !== 'running'"
            @click="action(row, 'restart')"
            >重启</el-button
          ><el-button v-if="canManagePersistence() && row.auth_mode === 'acl-password-v2'" link type="primary"
            @click="configurationInstance = row">配置核对</el-button>
          <el-button link type="primary" @click="showLogs(row)">日志</el-button
          ><el-button link type="primary" :disabled="row.status !== 'running'" @click="openLoad(row)">负载状态</el-button
          ><el-button link type="primary" :disabled="!canReadCredentials() || !!row.php_session_site_id || row.auth_mode !== 'acl-password-v2'" :loading="credentialsLoading" @click="showCredentials(row)">应用凭据</el-button
          ><el-button v-if="canManagePersistence() && row.auth_mode === 'acl-password-v2'" link type="primary"
            :disabled="row.status !== 'running'" @click="openPersistence(row)">持久化</el-button
          ><el-button link type="primary" :disabled="row.status !== 'running' || !!row.php_session_site_id" @click="showKeys(row)">查看键</el-button
          ><el-button link type="danger" @click="remove(row)"
            >删除</el-button
          ></template
        ></el-table-column
      >
    </el-table>
    <div class="redis-security">
      <strong>访问边界</strong
      ><span
        >普通实例使用回环地址和独立应用 ACL 凭据。逻辑库不是账号隔离边界。PHP 会话专用实例通过本站可访问的 Unix 套接字提供会话存储。</span
      >
    </div>
  </el-drawer>
  <el-dialog v-model="loadOpen" :title="`${loadInstance?.name || 'Redis'} · 负载状态`" width="min(580px, 96vw)" destroy-on-close>
    <section v-loading="loading" class="redis-load" aria-label="实时负载采样">
      <dl v-if="loadInstance?.load && loadInstance.status === 'running'">
        <dt>当前连接</dt><dd>{{ loadNumber(loadInstance.clients) }}</dd>
        <dt>监听端口</dt><dd>{{ loadInstance.php_session_site_id ? 'Unix 套接字' : loadInstance.port || '待核对' }}</dd>
        <dt>累计连接</dt><dd>{{ loadNumber(loadInstance.load.total_connections) }}</dd>
        <dt>常驻内存（RSS）</dt><dd>{{ memory(loadInstance.load.resident_bytes) }}</dd>
        <dt>内存碎片比率</dt><dd>{{ loadInstance.load.fragmentation_ratio?.toFixed(2) ?? '待核对' }}</dd>
        <dt>最近一次 fork（微秒）</dt><dd>{{ loadNumber(loadInstance.load.latest_fork_usec) }}</dd>
        <dt>已用内存</dt><dd>{{ memory(loadInstance.used_memory) }}</dd>
        <dt>内存峰值</dt><dd>{{ memory(loadInstance.load.peak_memory_bytes) }}</dd>
        <dt>累计拒绝连接</dt><dd>{{ loadNumber(loadInstance.load.rejected_connections) }}</dd>
        <dt>每秒命令数</dt><dd>{{ loadNumber(loadInstance.load.commands_per_second) }}</dd>
        <dt>累计命令</dt><dd>{{ loadNumber(loadInstance.load.total_commands) }}</dd>
        <dt>缓存命中</dt><dd>{{ loadNumber(loadInstance.load.cache_hits) }}</dd>
        <dt>缓存未命中</dt><dd>{{ loadNumber(loadInstance.load.cache_misses) }}</dd>
        <dt>累计命中率</dt><dd>{{ hitRate(loadInstance.load) }}</dd>
        <dt>已过期键</dt><dd>{{ loadNumber(loadInstance.load.expired_keys) }}</dd>
        <dt>已淘汰键</dt><dd>{{ loadNumber(loadInstance.load.evicted_keys) }}</dd>
        <dt>运行时长（秒）</dt><dd>{{ loadNumber(loadInstance.load.uptime_seconds) }}</dd>
        <dt>采样时间</dt><dd>{{ formatPanelDateTime(loadInstance.load.sampled_at) }}</dd>
      </dl>
      <el-empty v-else-if="!loading" description="当前实例暂无可核对的负载样本" :image-size="64" />
    </section>
    <template #footer>
      <el-button :loading="loading" @click="refresh">重新采样</el-button>
      <el-button @click="loadOpen = false">关闭</el-button>
    </template>
  </el-dialog>
  <RedisConfigurationDialog :api="api" :instance="configurationInstance" @close="configurationInstance = undefined" />
  <el-dialog v-model="credentialsOpen" :title="`${credentialsName || 'Redis'} · 应用连接凭据`" width="min(540px, 96vw)" destroy-on-close>
    <el-alert title="仅返回应用账号，不能执行管理类或危险命令。密码 60 秒后、关闭窗口、切换账号或隐藏页面时清空。" type="info" :closable="false" />
    <el-form v-if="credentials" label-position="top" autocomplete="off">
      <el-form-item label="本机地址"><el-input :model-value="`${credentials.host}:${credentials.port}`" readonly /></el-form-item>
      <el-form-item label="ACL 用户名"><el-input :model-value="credentials.username" readonly autocomplete="off" /></el-form-item>
      <el-form-item label="应用密码"><el-input :model-value="credentials.password" type="password" show-password readonly autocomplete="new-password" aria-label="Redis 应用密码" /></el-form-item>
    </el-form>
    <template #footer><el-button @click="clearCredentials">关闭并清空</el-button></template>
  </el-dialog>
  <el-dialog v-model="keysOpen" :title="`${keysInstance?.name || 'Redis'} · db${keysDB} 键浏览`" width="min(740px, 96vw)" class="redis-keys-dialog">
    <p class="redis-key-note">SCAN 每批最多请求 50 个键。文本字符串和哈希字段可按需读取、编辑（最多 4 KiB）；列表、有序集合、哈希和集合可查看最多 20 项。删除单键需要输入完整键名确认。</p>
    <div class="redis-key-toolbar">
      <el-select v-model="keysDB" aria-label="Redis 逻辑库" @change="loadKeys(false)"><el-option v-for="index in 16" :key="index - 1" :value="index - 1" :label="`db${index - 1}`" /></el-select>
      <el-input v-model="keysPattern" aria-label="Redis 键搜索模式" maxlength="128" placeholder="键名模式，例如 user:*" @keyup.enter="loadKeys(false)" />
      <el-button :loading="keysLoading" @click="loadKeys(false)">搜索</el-button>
    </div>
    <div class="redis-key-layout" v-loading="keysLoading">
      <div class="redis-key-list">
        <button v-for="name in keysList" :key="name" type="button" :class="{ active: keyInfo?.name === name }" @click="showKeyInfo(name)">{{ name }}</button>
        <el-empty v-if="!keysList.length" description="本批没有匹配的文本键" :image-size="55" />
      </div>
      <dl v-if="keyInfo" class="redis-key-info">
        <dt>键名</dt><dd>{{ keyInfo.name }}</dd>
        <dt>类型</dt><dd>{{ keyInfo.kind }}</dd>
        <dt>大小</dt><dd>{{ keyInfo.size < 0 ? '—' : keyInfo.kind === 'string' ? `${keyInfo.size} 字节` : `${keyInfo.size} 项` }}</dd>
        <dt>剩余有效期</dt><dd>{{ keyInfo.ttl_seconds === -1 ? '永久' : keyInfo.ttl_seconds < 0 ? '已过期' : `${keyInfo.ttl_seconds} 秒` }}</dd>
        <dt v-if="keyInfo.kind === 'string'">内容</dt>
        <dd v-if="keyInfo.kind === 'string'"><el-button v-if="keyValue === null" link type="primary" :loading="keyValueLoading" @click="loadKeyValue">查看文本</el-button><template v-else-if="keyEditing"><el-input v-model="keyDraft" type="textarea" :rows="5" aria-label="Redis 文本内容" /><div class="redis-key-edit-actions"><el-button size="small" @click="keyEditing = false">取消</el-button><el-button size="small" type="primary" :loading="keyValueSaving" @click="saveKeyValue">保存内容</el-button></div></template><template v-else><pre class="redis-key-value">{{ keyValue }}</pre><el-button link type="primary" @click="keyDraft = keyValue; keyEditing = true">编辑文本</el-button></template></dd>
        <dt v-if="keyInfo.kind === 'stream'">消息</dt>
        <dd v-if="keyInfo.kind === 'stream'">
          <el-button v-if="!keyPreview" link type="primary" :loading="keyPreviewLoading" @click="loadKeyPreview">预览最早消息</el-button>
          <template v-else>
            <small>按消息 ID 升序显示 {{ keyPreview.entries?.length ?? 0 }} / {{ keyPreview.total }} 条消息。每次最多显示 20 条。</small>
            <div v-if="keyPreview.entries?.length" class="redis-preview-list redis-stream-preview">
              <div v-for="entry in keyPreview.entries" :key="entry.id">
                <strong>消息 ID <code>{{ entry.id }}</code></strong>
                <dl>
                  <template v-for="(field, index) in entry.fields" :key="index">
                    <dt>{{ field.name || '（空字段名）' }}</dt>
                    <dd><span>{{ field.value || '（空值）' }}</span><small v-if="field.truncated">（已截断）</small></dd>
                  </template>
                </dl>
                <small v-if="entry.field_count > entry.fields.length">还有 {{ entry.field_count - entry.fields.length }} 个字段未显示</small>
              </div>
            </div>
            <el-button link type="primary" :loading="keyPreviewLoading" @click="loadKeyPreview">刷新消息预览</el-button>
          </template>
        </dd>
        <dt v-if="['hash', 'list', 'set', 'zset'].includes(keyInfo.kind)">内容</dt>
        <dd v-if="['hash', 'list', 'set', 'zset'].includes(keyInfo.kind)">
          <el-button v-if="!keyPreview" link type="primary" :loading="keyPreviewLoading" @click="loadKeyPreview">查看前 20 项</el-button>
          <template v-else><small>{{ keyPreview.sampled ? '抽样' : '从首项开始' }}显示 {{ keyPreview.items.length }} / {{ keyPreview.total }} 项；每项最多 512 字节</small><div class="redis-preview-list"><div v-for="(entry, index) in keyPreview.items" :key="index"><strong v-if="entry.name">{{ entry.name }}</strong><span>{{ entry.value }}</span><el-button v-if="keyPreview.kind === 'hash' && canEditHashField(entry.name)" link type="primary" size="small" :loading="keyHashLoading" @click="editHashField(entry.name)">编辑字段</el-button></div></div><div v-if="keyHashField !== null && keyHashValue !== null" class="redis-hash-editor"><strong>编辑字段：{{ keyHashField }}</strong><el-input v-model="keyHashDraft" type="textarea" :rows="3" aria-label="Redis 哈希字段内容" /><div><el-button size="small" @click="keyHashField = null; keyHashValue = null">取消</el-button><el-button size="small" type="danger" plain :loading="keyHashDeleting" @click="removeHashField">删除字段</el-button><el-button size="small" type="primary" :loading="keyHashSaving" @click="saveHashField">保存字段</el-button></div></div><template v-if="keyPreview.kind === 'hash'"><div v-if="keyHashAdding" class="redis-hash-editor"><strong>添加哈希字段</strong><el-input v-model="keyHashNewField" aria-label="新哈希字段名" maxlength="511" placeholder="字段名" /><el-input v-model="keyHashNewValue" type="textarea" :rows="3" aria-label="新哈希字段内容" /><div><el-button size="small" @click="keyHashAdding = false">取消</el-button><el-button size="small" type="primary" :loading="keyHashAddSaving" @click="addHashField">保存新字段</el-button></div></div><el-button v-else link type="primary" @click="keyHashAdding = true">添加字段</el-button></template><el-button link type="primary" :loading="keyPreviewLoading" @click="loadKeyPreview">刷新预览</el-button></template>
        </dd>
        <dt>操作</dt><dd><el-button link type="primary" @click="setKeyTTL">设置有效期</el-button><el-button link type="danger" @click="removeKey">删除此键</el-button></dd>
      </dl>
      <p v-else class="redis-key-placeholder">选择键名查看类型、大小和有效期。</p>
    </div>
    <div class="redis-key-footer"><small v-if="keysOmitted">{{ keysOmitted }} 个二进制或超长键名未显示</small><el-button :disabled="keysCursor === '0' || keysList.length >= 500" :loading="keysLoading" @click="loadKeys(true)">下一批</el-button></div>
  </el-dialog>
  <el-dialog v-model="createOpen" title="创建 Redis 实例" width="min(520px, 96vw)">
    <el-form label-position="top">
      <el-form-item label="实例名称"
        ><el-input
          v-model="form.name"
          maxlength="40"
          placeholder="例如：会话缓存"
      /></el-form-item>
      <el-form-item label="Redis 版本"
        ><el-select v-model="form.release_id" style="width: 100%"
          ><el-option
            v-for="item in releases"
            :key="item.id"
            :label="`Redis ${item.version}`"
            :value="item.id" /></el-select
      ></el-form-item>
      <el-form-item v-if="canCreatePHPSession()" label="用途">
        <el-select v-model="form.php_session_site_id" aria-label="Redis 实例用途" :loading="sessionSiteLoading">
          <el-option label="普通应用实例" value="" />
          <el-option v-for="site in sessionSiteChoices" :key="site.id" :value="site.id"
            :label="'PHP 会话 · ' + site.domain" />
        </el-select>
        <small v-if="sessionSiteError">{{ sessionSiteError }}</small>
      </el-form-item>
      <div class="redis-form-grid">
        <el-form-item v-if="!form.php_session_site_id" label="本机端口"
          ><el-input-number
            v-model="form.port"
            aria-label="Redis 监听端口"
            :min="16379"
            :max="16999"
            controls-position="right" /></el-form-item
        ><el-form-item label="最大内存（MB）"
          ><el-input-number
            v-model="form.max_memory_mb"
            aria-label="Redis 最大内存（MB）"
            :min="32"
            :max="16384"
            :step="32"
            controls-position="right"
        /></el-form-item>
      </div>
      <el-alert
        :closable="false"
        type="info"
        :title="form.php_session_site_id
          ? '实例使用单站 Unix 套接字与 AOF 持久化。创建后，在该网站 PHP 设置中选择它作为会话存储。'
          : '默认开启 AOF 持久化，内存达到上限后按 allkeys-lru 淘汰。'"
      />
    </el-form>
    <template #footer
      ><el-button @click="createOpen = false">取消</el-button
      ><el-button type="primary" :loading="loading" @click="submit"
        >创建并启动</el-button
      ></template
    >
  </el-dialog>
  <el-dialog v-model="persistenceOpen" :title="`${persistenceInstance?.name || 'Redis'} · 持久化`"
    width="min(560px, 96vw)" destroy-on-close>
    <el-alert v-if="persistenceError" :title="persistenceError" type="error" :closable="false" />
    <p v-if="persistenceNotice" role="status">{{ persistenceNotice }}</p>
    <el-alert v-if="persistence?.aof_replay_safe === false" title="此实例需要修复 AOF 事务恢复兼容性。重启时会保留原配置、凭据和数据，再应用修复。" type="warning" :closable="false" />
    <el-descriptions v-if="persistence" :column="1" border>
      <el-descriptions-item label="RDB 最近保存">{{ persistence.last_snapshot ? new Date(persistence.last_snapshot * 1000).toLocaleString()  : "本次启动后暂无保存时间" }}</el-descriptions-item>
      <el-descriptions-item label="RDB 当前状态">{{ persistence.snapshot_running ? "正在保存" : persistence.snapshot_status === "err" ? "最近保存失败" : persistence.snapshot_duration_seconds >= 0 ? "最近保存正常" : "空闲" }}</el-descriptions-item>
      <el-descriptions-item label="待快照变更">{{ persistence.changes_since_last_save }}</el-descriptions-item>
      <el-descriptions-item label="AOF 写入">{{ !persistence.aof_enabled ? "未启用" : persistence.aof_write_status === "ok" ? "正常" : "失败" }}</el-descriptions-item>
      <el-descriptions-item label="AOF 事务恢复">{{ persistence.aof_replay_safe === true ? "兼容检查通过" : persistence.aof_replay_safe === false ? "需要重启修复" : "尚未核验" }}</el-descriptions-item>
      <el-descriptions-item v-if="persistence.aof_enabled" label="AOF 重写">{{ persistence.aof_rewrite_running ? "进行中" : persistence.aof_rewrite_scheduled ? "已排队" : "空闲" }}</el-descriptions-item>
    </el-descriptions>
    <el-alert v-if="persistenceConfirm" title="Redis 将在后台创建 RDB 快照。数据量较大时可能增加内存和磁盘负载。" :closable="false" type="warning" />
    <template #footer>
      <el-button @click="persistenceOpen = false">关闭</el-button>
      <el-button :loading="persistenceBusy" @click="updatePersistence()">刷新状态</el-button>
      <el-button v-if="persistence?.aof_replay_safe === false" :loading="persistenceBusy" type="warning" @click="repairAOFReplay()">重启并应用修复</el-button>
      <template v-if="persistenceConfirm">
        <el-button @click="persistenceConfirm = false">取消</el-button>
        <el-button :disabled="persistenceBusy" type="primary" @click="updatePersistence(true)">确认创建</el-button>
      </template>
      <el-button v-else :disabled="persistenceBusy || !persistence || persistence.aof_replay_safe !== true || persistence.snapshot_running || persistence.aof_rewrite_running || persistence.aof_rewrite_scheduled"
        type="primary" @click="persistenceConfirm = true">创建 RDB 快照</el-button>
    </template>
  </el-dialog>
  <el-dialog v-model="logsOpen" :title="(logsInstance?.name || 'Redis') + ' · 服务日志'" width="min(760px, 96vw)">
    <el-input v-model="logsQuery" aria-label="筛选当前 Redis 日志" placeholder="在最近 200 条服务日志中搜索"
      maxlength="128" clearable />
    <p v-if="logsLoading" role="status">正在读取服务日志…</p>
    <el-alert v-else-if="logsError" :title="logsError" type="error" :closable="false" />
    <pre v-else class="redis-logs">{{ filteredLogs || (logsQuery.trim() && logs ? "没有匹配的日志" : "暂无日志") }}</pre>
    <template #footer>
      <el-button :icon="Tickets" @click="logsOpen = false">关闭</el-button>
      <el-button v-if="logsInstance" :icon="Refresh" :loading="logsLoading" @click="showLogs(logsInstance)">刷新日志</el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.redis-load dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 10px 20px; }
.redis-load dt { color: var(--muted); }
.redis-load dd { font-variant-numeric: tabular-nums; margin: 0; overflow-wrap: anywhere; }
.redis-summary {
  display: grid;
  grid-template-columns: repeat(3, minmax(100px, 1fr)) auto;
  gap: 12px;
  margin-bottom: 18px;
}
.redis-summary > div {
  border: 1px solid #e8edf3;
  border-radius: 8px;
  padding: 14px 16px;
  background: #fff;
}
.redis-summary small {
  display: block;
  color: #718096;
  margin-bottom: 8px;
}
.redis-summary strong {
  font-size: 24px;
  color: #172033;
}
.redis-summary .green {
  color: #08a858;
}
.redis-instance-filters{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px}
.redis-summary .redis-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  border: 0;
  padding: 0;
}
.redis-table {
  border: 1px solid #e8edf3;
  border-radius: 8px;
}
.redis-table strong,
.redis-table small {
  display: block;
}
.redis-table small {
  color: #94a3b8;
  margin-top: 4px;
}
.redis-security {
  display: flex;
  gap: 12px;
  margin-top: 16px;
  padding: 14px 16px;
  border-radius: 8px;
  background: #f0fbf5;
  color: #4b6474;
  font-size: 13px;
}
.redis-security strong {
  color: #08a858;
  white-space: nowrap;
}
.redis-form-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
}
.redis-form-grid :deep(.el-input-number) {
  width: 100%;
}
.redis-logs {
  max-height: 480px;
  overflow: auto;
  margin: 0;
  padding: 16px;
  background: #111820;
  color: #d9e7df;
  border-radius: 7px;
  font:
    12px/1.6 ui-monospace,
    monospace;
  white-space: pre-wrap;
}
.redis-key-note { margin: 0 0 14px; color: #718096; font-size: 12px; line-height: 1.5; }
.redis-key-toolbar { display: grid; grid-template-columns: 95px minmax(0,1fr) auto; gap: 8px; margin-bottom: 12px; }
.redis-key-layout { display: grid; grid-template-columns: minmax(0,1.2fr) minmax(0,1fr); gap: 12px; min-height: 260px; }
.redis-key-list { max-height: 340px; overflow: auto; border: 1px solid #e4ebf2; border-radius: 6px; }
.redis-key-list button { display: block; width: 100%; padding: 9px 12px; border-bottom: 1px solid #edf1f5; color: #344966; font-size: 12px; text-align: left; overflow-wrap: anywhere; }
.redis-key-list button:hover,.redis-key-list button.active { background: #eaf9f1; color: #078e4a; }
.redis-key-info { display: grid; grid-template-columns: 74px minmax(0,1fr); align-content: start; gap: 13px 8px; margin: 0; padding: 15px; border: 1px solid #e4ebf2; border-radius: 6px; font-size: 12px; }
.redis-key-info dt { color: #73849b; }.redis-key-info dd { margin: 0; color: #243954; overflow-wrap: anywhere; }
.redis-key-value { max-height: 160px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; margin: 0; padding: 8px; background: #f5f8fa; border: 1px solid #e4ebf2; border-radius: 4px; font: 12px/1.5 ui-monospace, monospace; }
.redis-preview-list { max-height: 180px; overflow: auto; margin: 7px 0; border: 1px solid #e4ebf2; border-radius: 4px; }
.redis-preview-list > div { display: grid; gap: 3px; padding: 7px 9px; border-bottom: 1px solid #edf1f5; }
.redis-preview-list > div:last-child { border-bottom: 0; }
.redis-stream-preview { max-height: 300px; }
.redis-stream-preview dl { display: grid; grid-template-columns: minmax(5rem, 1fr) minmax(0, 2fr); gap: 4px 10px; margin: 0; font-size: 12px; }
.redis-stream-preview dt, .redis-stream-preview dd { margin: 0; overflow-wrap: anywhere; white-space: pre-wrap; }
.redis-preview-list strong { color: #52647d; font-weight: 600; }
.redis-preview-list span { white-space: pre-wrap; overflow-wrap: anywhere; font: 12px/1.4 ui-monospace, monospace; }
.redis-hash-editor { display: grid; gap: 7px; margin: 8px 0; }
.redis-hash-editor strong { font-size: 12px; overflow-wrap: anywhere; }
.redis-hash-editor > div:last-child { display: flex; justify-content: flex-end; gap: 6px; }
.redis-key-edit-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 8px; }
.redis-key-placeholder { display: grid; place-items: center; margin: 0; border: 1px solid #e4ebf2; border-radius: 6px; color: #8796aa; font-size: 12px; }
.redis-key-footer { display: flex; justify-content: space-between; align-items: center; margin-top: 12px; color: #8594a7; }
@media (max-width: 760px) {
  .redis-key-layout { grid-template-columns: 1fr; }
  .redis-key-toolbar { grid-template-columns: 95px minmax(0,1fr); }
  .redis-key-toolbar > .el-button { grid-column: 1/-1; }
  .redis-summary {
    grid-template-columns: 1fr 1fr;
  }
  .redis-summary .redis-actions {
    grid-column: 1/-1;
  }
  .redis-form-grid {
    grid-template-columns: 1fr;
  }
  .redis-security {
    flex-direction: column;
  }
}
</style>
