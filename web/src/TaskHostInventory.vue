<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";
import { formatPanelDateTime } from "./panelTime";
import HardeningServiceDetail from "./HardeningServiceDetail.vue";

type API = <T>(path: string, method?: string, body?: unknown, key?: string, signal?: AbortSignal) => Promise<T>;
type Inventory = {
  view: string;
  checked_at: string;
  rows: Record<string, string>[];
  partial: boolean;
  available: boolean;
  detail?: string;
};
const props = defineProps<{ api: API; view: string; enabled: boolean; active: boolean; sysvStartup: boolean; sshSources: boolean; canRepairFiles?: boolean; canReadServiceDetail?: boolean; source?: "task-manager" | "system-hardening" }>();
const columnsByView: Record<string, Record<string, string>> = {
  services: { name: "服务", load_state: "加载", active_state: "运行状态", sub_state: "子状态", description: "说明" },
  startup: { name: "服务", startup_state: "开机启动", preset: "系统预设" },
  "sysv-startup": { name: "初始化脚本", startup_state: "启动链接", runlevels: "运行级别" },
  accounts: { name: "系统账户", uid: "UID", gid: "GID", home: "主目录", shell: "登录 Shell" },
  network: { protocol: "协议", state: "状态", local: "本地端点", peer: "对端", receive_queue: "接收队列", send_queue: "发送队列" },
  cron: { source: "来源", timing: "执行时间", account: "账户" },
  "critical-files": { path: "系统文件", owner: "UID / GID", mode: "实际权限", limit: "权限上限", immutable: "写保护", state: "权限核查" },
  "kernel-audit": { metric: "内核审计项目", value: "当前状态" },
  ssh: { name: "账户", session: "会话", remote_host: "远端", terminal: "终端", state: "状态", started_at: "开始时间" },
};
const startupSource = ref<"systemd" | "sysv">("systemd");
const startupSources = [{ label: "systemd 服务", value: "systemd" }, { label: "SysV 初始化脚本", value: "sysv" }];
const activeView = computed(() => props.view === "startup" && props.sysvStartup && startupSource.value === "sysv"
  ? "sysv-startup" : props.view);
const columns = computed(() => activeView.value === "ssh" && props.sshSources
  ? { ...columnsByView.ssh, source: "来源" } : columnsByView[activeView.value]);
const sourceURL = computed(() => props.source === "system-hardening"
  ? "/software/system-hardening/inventory/"
  : "/app-modules/task-manager/inventory/");
const report = ref<Inventory>();
const query = ref(""), stateFilter = ref("");
const busy = ref(false);
const error = ref("");
const repairing = ref("");
const repaired = ref("");
const selectedService = ref("");
const canInspectService = computed(() => props.canReadServiceDetail && props.active && props.enabled &&
  (activeView.value === "services" || activeView.value === "startup"));
const serviceUrl = computed(() => props.source === "system-hardening"
  ? "/software/system-hardening/services/"
  : "/app-modules/task-manager/services/");
const validServiceUnit = /^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,180}\.service$/;
let viewGeneration = 0;
const repairEnabled = computed(() => props.canRepairFiles && props.active && props.enabled &&
  props.source === "system-hardening" && activeView.value === "critical-files");
let request: AbortController | undefined;
const stateField = computed(() => ({
  services: "active_state", startup: "startup_state", "sysv-startup": "startup_state", network: "state", "critical-files": "state",
} as Record<string, string>)[activeView.value]);
const stateLabels: Record<string, Record<string, string>> = {
  active_state: { active: "运行中", inactive: "已停止", failed: "失败", activating: "启动中", deactivating: "停止中", reloading: "重载中" },
  startup_state: { enabled: "已启用", disabled: "已禁用", masked: "已屏蔽", static: "静态服务", generated: "系统生成" },
  state: { LISTEN: "监听", ESTAB: "已连接", UNCONN: "未连接", "TIME-WAIT": "关闭等待", "CLOSE-WAIT": "等待关闭" },
};
const stateLabel = (field: string, value: string) => stateLabels[field]?.[value] || value;
const availableStates = computed(() => {
  const field = stateField.value;
  if (!field || !report.value) return [];
  const values = [...report.value.rows.map(row => row[field]), stateFilter.value].filter(Boolean);
  return [...new Set(values)].sort();
});
const protocol = ref("");
const protocols = computed(() => activeView.value === "network"
  ? [...new Set([...(report.value?.rows ?? []).map(row => row.protocol), protocol.value].filter(Boolean))].sort()
  : []);
function sortValue(row: Record<string, string>, field: string) {
  const value = row[field];
  if (["uid", "gid", "receive_queue", "send_queue"].includes(field) && /^\d+$/.test(value)) return Number(value);
  return value;
}
const rows = computed(() => {
  const term = query.value.trim().toLocaleLowerCase();
  const fields = Object.keys(columns.value || {});
  return report.value?.rows.filter(row =>
    (!protocol.value || row.protocol === protocol.value) &&
    (!stateFilter.value || row[stateField.value] === stateFilter.value) &&
    (!term || fields.some(field => row[field].toLocaleLowerCase().includes(term) ||
      stateLabel(field, row[field]).toLocaleLowerCase().includes(term))),
  ) ?? [];
});

async function refresh() {
  const view = activeView.value;
  const fields = columns.value;
  if (!props.active || !props.enabled || !fields || busy.value) return;
  const controller = new AbortController();
  request = controller;
  busy.value = true;
  error.value = "";
  try {
    const response = await props.api<Inventory>(sourceURL.value + view, "GET", undefined, undefined, controller.signal);
    if (request !== controller || controller.signal.aborted) return;
    if (response.view !== view || typeof response.available !== "boolean" || typeof response.partial !== "boolean" ||
        !Number.isFinite(Date.parse(response.checked_at)) || !Array.isArray(response.rows) || response.rows.length > 256 ||
        response.rows.some(row => !row || typeof row !== "object" ||
          !Object.keys(fields).every(key => typeof row[key] === "string"))) {
      throw new Error("系统清单的来源或数据格式无法核对");
    }
    report.value = response;
  } catch (cause) {
    if (request === controller && !controller.signal.aborted) {
      report.value = undefined;
      error.value = cause instanceof Error ? cause.message : String(cause);
    }
  } finally {
    if (request === controller) {
      request = undefined;
      busy.value = false;
    }
  }
}

function repairable(row: Record<string, string>) {
  return repairEnabled.value && /^\/etc\/[a-z.]+$/.test(row.path) && /^[a-f0-9]{64}$/.test(row.repair_token) &&
    /^[0-7]{4}$/.test(row.mode) && /^[0-7]{4}$/.test(row.limit);
}

async function repairFile(row: Record<string, string>) {
  if (!repairable(row) || busy.value || repairing.value) return;
  const generation = viewGeneration, { path, repair_token: expected } = row;
  const before = Number.parseInt(row.mode, 8), target = before & Number.parseInt(row.limit, 8);
  const mode = target.toString(8).padStart(4, "0");
  repairing.value = path;
  repaired.value = error.value = "";
  try {
    await ElMessageBox.confirm(`将 ${path} 的权限从 ${row.mode} 收紧至 ${mode}？`,
      "修复系统文件权限", { type: "warning", confirmButtonText: "修复权限", cancelButtonText: "取消" });
    if (generation !== viewGeneration || !repairEnabled.value ||
        !report.value?.rows.some(current => current.path === path && current.repair_token === expected)) return;
    const result = await props.api<{ file: string; before: number; after: number }>(
      `/software/system-hardening/critical-files/${path.slice('/etc/'.length)}/repair`, "POST", { expected });
    if (generation !== viewGeneration) return;
    if (result.file !== path.slice('/etc/'.length) || result.before !== before || result.after !== target) {
      throw new Error("文件权限修复回执无法核对");
    }
    await refresh();
    if (generation !== viewGeneration) return;
    if (error.value || !report.value?.rows.some(current => current.path === path && current.mode === mode && current.state === "权限符合")) {
      throw new Error("未能在当前系统清单中核对修复后的真实权限");
    }
    repaired.value = `${path} 的实际权限已核对为 ${mode}`;
  } catch (cause) {
    if (generation === viewGeneration && cause instanceof Error) error.value = cause.message;
  } finally {
    if (generation === viewGeneration) repairing.value = "";
  }
}

function protectionID(row: Record<string, string>) {
  if (row.path === "/var/spool/cron/crontabs" && row.protection_id === "user-cron-directory") return row.protection_id;
  if (row.path === "/etc/ssh/sshd_config" && row.protection_id === "ssh-config") return row.protection_id;
  const file = /^\/etc\/([a-z.]+)$/.exec(row.path)?.[1];
  if (file && (row.protection_id === file || !row.protection_id)) return file;
  const cron = /^\/etc\/cron[.]d\/([A-Za-z0-9_-]{1,100})$/.exec(row.path)?.[1];
  if (cron && row.protection_id === 'cron.d-' + cron) return row.protection_id;
  const unit = /^\/etc\/systemd\/system\/([A-Za-z0-9][A-Za-z0-9_.@-]{0,98}[.]service)$/.exec(row.path)?.[1];
  if (unit && row.protection_id === "local-unit-" + unit) return row.protection_id;
  const dropin = /^\/etc\/systemd\/system\/([A-Za-z0-9][A-Za-z0-9_.@-]{0,98}[.]service)[.]d(?:\/([A-Za-z0-9][A-Za-z0-9_.-]{0,79}[.]conf))?$/.exec(row.path);
  if (dropin) {
    const [_, service, filename] = dropin;
    const expected = filename ? "local-dropin-file-" + service + "~" + filename : "local-dropin-directory-" + service;
    if (row.protection_id === expected) return row.protection_id;
  }
}

function protectionAction(row: Record<string, string>) {
  if (!repairEnabled.value || !protectionID(row) || !/^[a-f0-9]{64}$/.test(row.protection_token)) return;
  if (row.protection_action === "protect" || row.protection_action === "release") return row.protection_action;
}

async function changeFileProtection(row: Record<string, string>) {
  const action = protectionAction(row), name = protectionID(row);
  if (!action || !name || busy.value || repairing.value) return;
  const generation = viewGeneration, { path, protection_token: expected } = row;
  const protect = action === "protect";
  const label = protect ? "启用写保护" : "解除写保护";
  repairing.value = path;
  repaired.value = error.value = "";
  try {
    try {
      let lockEffects = "内核会阻止写入、删除和替换该文件。";
      if (row.protection_id === "user-cron-directory") {
        lockEffects = "已有任务可继续运行。解除保护前，crontab 将无法新建、编辑或删除用户的计划任务。";
      } else if (row.protection_id.startsWith("local-dropin-directory-")) {
        lockEffects = "内核会阻止新建、删除和替换此服务的覆盖配置。已有配置的内容可在对应行单独锁定。";
      } else if (row.protection_id.startsWith("local-unit-") || row.protection_id.startsWith("local-dropin-file-")) {
        lockEffects = "该服务定义将禁止修改、删除和替换，当前服务进程会继续运行。更新此文件前需解除保护。";
      } else if (row.target_kind === "directory") {
        lockEffects = "内核会阻止新建、删除和替换目录条目。已有任务文件的内容可在对应行单独锁定。";
      }
      const question = protect ? `锁定 ${path}？${lockEffects}` : `确认解除云栈对 ${path} 的写保护？`;
      await ElMessageBox.confirm(question, label, { type: "warning", confirmButtonText: label, cancelButtonText: "取消" });
    } catch {
      return;
    }
    if (generation !== viewGeneration || !repairEnabled.value ||
        !report.value?.rows.some(current => current.path === path && current.protection_token === expected)) return;
    const result = await props.api<{ file: string; protected: boolean }>(
      `/software/system-hardening/critical-files/${name}/${action}`, "POST", { expected });
    if (generation !== viewGeneration) return;
    if (result.file !== name || result.protected !== protect) throw new Error("写保护回执无法核对");
    await refresh();
    if (generation !== viewGeneration) return;
    const status = protect ? "云栈写保护" : "未锁定";
    if (error.value || !report.value?.rows.some(current => current.path === path && current.immutable === status)) {
      throw new Error("无法在当前清单中核对内核写保护状态");
    }
    repaired.value = `${path} 已核对为${status}`;
  } catch (cause) {
    if (generation === viewGeneration && cause instanceof Error) {
      await refresh();
      if (generation === viewGeneration) error.value ||= cause.message;
    }
  } finally {
    if (generation === viewGeneration) repairing.value = "";
  }
}

watch([() => props.active, () => props.enabled, activeView, sourceURL, () => props.sshSources], () => {
  viewGeneration++;
  repairing.value = repaired.value = "";
  selectedService.value = "";
  request?.abort();
  request = undefined;
  report.value = undefined;
  query.value = "";
  stateFilter.value = "";
  protocol.value = "";
  error.value = "";
  busy.value = false;
  void refresh();
}, { immediate: true });
watch(canInspectService, allowed => {
  if (!allowed) selectedService.value = "";
});
onBeforeUnmount(() => { viewGeneration++; request?.abort(); });
</script>

<template>
  <section class="task-host-inventory" aria-label="系统清单">
    <el-alert v-if="!enabled" title="更新任务管理器至 1.3.0 后可读取此清单。" type="info" :closable="false" />
    <template v-else>
      <el-segmented v-if="view === 'startup' && sysvStartup" v-model="startupSource" :options="startupSources" aria-label="启动项来源" />
      <div class="inventory-controls">
        <el-input v-model="query" clearable aria-label="搜索清单" placeholder="搜索清单" />
        <el-select v-if="activeView === 'network'" v-model="protocol" aria-label="筛选网络协议">
          <el-option value="" label="全部协议" />
          <el-option v-for="name in protocols" :key="name" :label="name" :value="name" />
        </el-select>
        <el-select v-if="stateField" v-model="stateFilter" aria-label="筛选清单状态">
          <el-option value="" label="全部状态" />
          <el-option v-for="state in availableStates" :key="state" :label="stateLabel(stateField, state)" :value="state" />
        </el-select>
        <el-button :loading="busy" :disabled="!!repairing" @click="refresh">刷新清单</el-button>
        <span v-if="report">匹配 {{ rows.length }} / {{ report.rows.length }} · {{ formatPanelDateTime(report.checked_at) }}</span>
      </div>
      <p v-if="activeView === 'critical-files'">核查文件所有者、权限和实际内核锁定标记。系统配置、Cron 目录和各任务文件均可独立锁定。</p>
      <el-alert v-if="repaired" :title="repaired" type="success" :closable="false" />
      <el-alert v-if="error || report?.available === false" :title="error || report?.detail || '无法读取系统清单'"
        type="warning" :closable="false" />
      <el-alert v-if="report?.partial" title="部分条目无法核对或达到读取上限，当前只显示已读到的条目。"
        type="warning" :closable="false" />
      <el-table v-if="report && (report.available || report.rows.length > 0)" :data="rows" empty-text="当前没有符合条件的记录">
        <el-table-column v-for="(label, field) in columns" :key="field" :prop="field" :label="label"
          :min-width="['description', 'source', 'path'].includes(field) ? 220 : 120" sortable :sort-by="(row: Record<string, string>) => sortValue(row, field)">
          <template #default="{ row }">{{ stateLabel(field, row[field]) }}</template>
        </el-table-column>
        <el-table-column v-if="canInspectService" label="操作" width="96">
          <template #default="{ row }">
            <el-button v-if="validServiceUnit.test(row.name)" link type="primary" :aria-label="row.name + ' 详情'"
              @click="selectedService = row.name">详情</el-button>
          </template>
        </el-table-column>
        <el-table-column v-if="repairEnabled" label="操作" min-width="120">
          <template #default="{ row }">
            <el-button v-if="repairable(row)" link type="primary" :disabled="busy || !!repairing"
              :loading="repairing === row.path" @click="repairFile(row)">修复权限</el-button>
            <el-button v-if="protectionAction(row)" link type="primary" :disabled="busy || !!repairing"
              :loading="repairing === row.path" @click="changeFileProtection(row)">
              {{ row.protection_action === "protect" ? "启用写保护" : "解除写保护" }}
            </el-button>
          </template>
        </el-table-column>
      </el-table>
      <HardeningServiceDetail v-if="canInspectService && selectedService" :key="selectedService"
        :unit="selectedService" :service-url="serviceUrl" :api="api" @close="selectedService = ''" />
    </template>
  </section>
</template>

<style scoped>
.task-host-inventory { display: grid; gap: 12px; }
.inventory-controls { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.inventory-controls .el-input { width: min(100%, 19rem); }
.inventory-controls .el-select { width: min(100%, 10rem); }
</style>
