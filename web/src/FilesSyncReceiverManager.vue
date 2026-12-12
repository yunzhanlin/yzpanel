<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { ElMessageBox } from "element-plus";
import { newRemoteRequestID } from "./remoteSync";
import { formatPanelDateTime } from "./panelTime";

interface Peer {
  address: string;
  port: number;
  username: string;
  host_key: string;
  root: string;
  backup_root: string;
}

interface Receiver {
  id: string;
  name: string;
  source: string;
  peer: Peer;
  fingerprint?: string;
  status: "preparing" | "stopped" | "running" | "attention";
  revision: string;
}
interface ReceiverInput {
  id: string;
  name: string;
  address: string;
  port: number | undefined;
  source: string;
  public_key: string;
}
const props = defineProps<{ api: <T>(path: string, method?: string, body?: unknown) => Promise<T> }>();
const endpoint = "/app-modules/files-sync/receivers";
const states = { preparing: "待完成配置", stopped: "接收已暂停", running: "正在接收", attention: "需核对" };
const rows = ref<Receiver[]>([]);
const busy = ref(false), error = ref(""), notice = ref("");
const form = ref<ReceiverInput>();
const prepared = ref<ReceiverInput>();
const selected = ref<Receiver>();
interface IntakeEntry { name: string; directory: boolean; bytes: number; modified_at: string }
interface IntakeInventory {
  receiver_id: string; path: string; entries: IntakeEntry[]; truncated: boolean; skipped: number; observed_at: string;
}
const inventoryReceiver = ref<Receiver>();
const inventory = ref<IntakeInventory>();
const inventoryPath = ref("");
const inventoryBusy = ref(false);
const inventoryError = ref("");
let inventoryEpoch = 0;

function closeInventory() {
  inventoryEpoch++;
  inventoryReceiver.value = undefined;
  inventory.value = undefined;
  inventoryPath.value = "";
  inventoryError.value = "";
  inventoryBusy.value = false;
}

function safeInventoryPath(path: string) {
  return path === "" || path.length <= 1024 && path.split("/").every(part =>
    !!part && part !== "." && part !== ".." && !part.startsWith(".panel-") && !/[\\\u0000-\u001f\u007f]/.test(part));
}

async function readInventory(path: string) {
  const receiver = inventoryReceiver.value;
  if (!receiver) return;
  const current = ++inventoryEpoch;
  inventory.value = undefined;
  inventoryError.value = "";
  inventoryPath.value = path;
  inventoryBusy.value = false;
  if (!safeInventoryPath(path)) {
    inventoryError.value = "请输入接收目录内的有效相对路径";
    return;
  }
  inventoryBusy.value = true;
  try {
    const query = path ? "?" + new URLSearchParams({ path }) : "";
    const out = await props.api<IntakeInventory>(`${endpoint}/${receiver.id}/inventory${query}`);
    if (current !== inventoryEpoch || inventoryReceiver.value?.id !== receiver.id) return;
    if (out.receiver_id !== receiver.id || out.path !== path || !Array.isArray(out.entries) ||
        !Number.isInteger(out.skipped) || out.skipped < 0 || out.entries.length + out.skipped > 250 ||
        typeof out.truncated !== "boolean" || !Number.isFinite(Date.parse(out.observed_at)) ||
        out.entries.some(entry => !entry || !entry.name || entry.name.includes("/") || !safeInventoryPath(entry.name) ||
          typeof entry.directory !== "boolean" || !Number.isSafeInteger(entry.bytes) || entry.bytes < 0 ||
          !Number.isFinite(Date.parse(entry.modified_at)))) {
      throw new Error("收件清单与当前接收目录不一致");
    }
    inventory.value = out;
  } catch (cause) {
    if (current === inventoryEpoch) inventoryError.value = cause instanceof Error ? cause.message : "无法读取收件清单";
  } finally {
    if (current === inventoryEpoch) inventoryBusy.value = false;
  }
}

function openInventory(receiver: Receiver) {
  closeInventory();
  selected.value = undefined;
  inventoryReceiver.value = receiver;
  void readInventory("");
}

function openConnectionDetails(receiver: Receiver) {
  closeInventory();
  selected.value = receiver;
}

function openInventoryChild(entry: IntakeEntry) {
  if (!inventory.value || !entry.directory) return;
  const current = inventory.value.path;
  void readInventory(current ? current + "/" + entry.name : entry.name);
}

const ready = computed(() => {
  const item = form.value;
  return item && item.name.trim() && item.address.trim() && item.source.trim() && item.public_key.trim() && item.port && item.port >= 1024;
});
let epoch = 0;

function verifyItem(row: Receiver) {
  return row && /^[a-f0-9]{32}$/.test(row.id) && /^[a-f0-9]{64}$/.test(row.revision) &&
    row.peer?.username === `pfs${row.id.slice(0, 24)}` && row.peer.root === "/payload" && row.peer.backup_root === "/backups" &&
    Object.hasOwn(states, row.status);
}
async function refresh() {
  const generation = ++epoch;
  busy.value = true;
  error.value = "";
  try {
    const out = await props.api<{ receivers: Receiver[] }>(endpoint);
    if (epoch !== generation) return;
    if (!Array.isArray(out.receivers) || out.receivers.length > 16 || !out.receivers.every(verifyItem)) {
      throw new Error("接收端列表的实际状态无法核对");
    }
    rows.value = out.receivers;
    if (selected.value) selected.value = rows.value.find(item => item.id === selected.value?.id);
    if (inventoryReceiver.value && !rows.value.some(item => item.id === inventoryReceiver.value?.id && item.status !== "preparing")) closeInventory();
  } catch (cause) {
    if (epoch === generation) {
      error.value = cause instanceof Error ? cause.message : "读取接收端失败";
      rows.value = [];
      selected.value = undefined;
      closeInventory();
    }
  } finally {
    if (epoch === generation) busy.value = false;
  }
}

function create() {
  form.value = { id: newRemoteRequestID(), name: "", address: "", port: 19300, source: "", public_key: "" };
  prepared.value = undefined;
  error.value = notice.value = "";
}
async function prepare() {
  if (!form.value || !ready.value || busy.value) return;
  const generation = ++epoch;
  const sent = prepared.value ?? { ...form.value, public_key: form.value.public_key.trim() };
  prepared.value = sent;
  busy.value = true;
  error.value = notice.value = "";
  try {
    const row = await props.api<Receiver>(endpoint, "POST", sent);
    if (epoch !== generation) return;
    if (!verifyItem(row) || row.id !== sent.id || row.status === "preparing") throw new Error("原接收端尚待配置核对");
    notice.value = row.status === "running" ? "已核对原接收端正在监听。" : "已准备接收端。启用后开始监听。";
    form.value = prepared.value = undefined;
    await refresh();
  } catch (cause) {
    if (epoch === generation) error.value = cause instanceof Error ? cause.message : "恢复原准备请求前请先刷新";
  } finally {
    if (epoch === generation) busy.value = false;
  }
}

async function change(row: Receiver, enabled: boolean) {
  if (busy.value) return;
  const generation = ++epoch;
  busy.value = true;
  error.value = notice.value = "";
  const action = enabled ? "启用" : "暂停";
  try {
    const accepted = await ElMessageBox.confirm(
      enabled ? `在 ${row.peer.address} 的 ${row.peer.port} 端口接收来自 ${row.source} 的公钥连接。` : "暂停会断开该接收端的会话，已接收文件和备份保留。",
      `${action}「${row.name}」`, { confirmButtonText: action, cancelButtonText: "取消", type: "warning" },
    ).then(() => true, () => false);
    if (!accepted || epoch !== generation) return;
    const out = await props.api<Receiver>(`${endpoint}/${row.id}`, "PUT", { expected_revision: row.revision, enabled });
    if (epoch !== generation) return;
    if (!verifyItem(out) || out.id !== row.id || out.status !== (enabled ? "running" : "stopped")) throw new Error("接收端监听回执尚未核对");
    notice.value = enabled ? "已核对专用 SFTP 监听和主机公钥。" : "接收已暂停，原文件和备份已保留。";
    await refresh();
  } catch (cause) {
    if (epoch === generation) {
      await refresh();
      if (epoch === generation + 1) error.value = cause instanceof Error ? cause.message : "接收端结果仍待核对";
    }
  } finally {
    if (epoch === generation) busy.value = false;
  }
}

async function resumePreparation(row: Receiver) {
  if (busy.value) return;
  const generation = ++epoch;
  busy.value = true;
  error.value = notice.value = "";
  try {
    const out = await props.api<Receiver>(`${endpoint}/${row.id}`, "PUT", { expected_revision: row.revision, resume_preparation: true });
    if (epoch !== generation) return;
    if (!verifyItem(out) || out.id !== row.id || out.status !== "stopped") throw new Error("原接收端仍待配置核对");
    notice.value = "已完成原接收端配置，可启用接收。";
    if (form.value?.id === row.id) form.value = prepared.value = undefined;
    await refresh();
  } catch (cause) {
    if (epoch === generation) error.value = cause instanceof Error ? cause.message : "原接收端仍待配置核对";
  } finally {
    if (epoch === generation) busy.value = false;
  }
}

function exportPairing(row: Receiver) {
  const payload = JSON.stringify({ receiver_id: row.id, remote_target: row.peer, fingerprint: row.fingerprint }, null, 2);
  const url = URL.createObjectURL(new Blob([payload], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `yunzhan-files-sync-${row.id.slice(0, 8)}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

onBeforeUnmount(() => { epoch++; closeInventory(); });
void refresh();
</script>

<template>
  <section v-loading="busy" aria-label="文件同步接收端" class="files-receivers">
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <el-alert v-if="notice" :title="notice" type="success" :closable="false" />
    <div class="receiver-actions">
      <el-button type="primary" :disabled="busy || !!form || rows.length >= 16" @click="create">添加接收端</el-button>
      <el-button :disabled="busy" @click="refresh">刷新状态</el-button>
    </div>
    <el-form v-if="form" label-position="top" :disabled="busy">
      <div class="receiver-fields">
        <el-form-item label="接收端名称"><el-input v-model="form.name" maxlength="40" :disabled="!!prepared" /></el-form-item>
        <el-form-item label="本机监听 IP"><el-input v-model="form.address" maxlength="64" :disabled="!!prepared" /></el-form-item>
        <el-form-item label="独立 SFTP 端口"><el-input-number v-model="form.port" :min="1024" :max="65535" :precision="0" :disabled="!!prepared" /></el-form-item>
        <el-form-item label="允许的发送端 IP 或网段"><el-input v-model="form.source" maxlength="64" :disabled="!!prepared" /></el-form-item>
      </div>
      <el-form-item label="发送端 Ed25519 公钥"><el-input v-model="form.public_key" type="textarea" :rows="3" maxlength="1024" :disabled="!!prepared" /></el-form-item>
      <div class="receiver-actions">
        <el-button type="primary" :disabled="busy || !ready" @click="prepare">{{ prepared ? "继续原配置" : "准备接收端" }}</el-button>
        <el-button :disabled="busy" @click="form = prepared = undefined">关闭表单</el-button>
      </div>
    </el-form>
    <el-table :data="rows" empty-text="尚无接收端" row-key="id">
      <el-table-column prop="name" label="名称" min-width="110" />
      <el-table-column prop="source" label="允许来源" min-width="145" />
      <el-table-column label="状态" min-width="120">
        <template #default="{ row }"><el-tag :type="row.status === 'running' ? 'success' : row.status === 'stopped' ? 'info' : 'warning'">{{ states[row.status as keyof typeof states] }}</el-tag></template>
      </el-table-column>
      <el-table-column label="操作" min-width="220">
        <template #default="{ row }">
          <el-button v-if="row.status === 'preparing'" link type="primary" :disabled="busy" @click="resumePreparation(row)">继续原配置</el-button>
          <el-button v-if="row.status === 'stopped'" link type="primary" :disabled="busy" @click="change(row, true)">启用</el-button>
          <el-button v-if="['running','attention'].includes(row.status)" link type="warning" :disabled="busy" @click="change(row, false)">暂停</el-button>
          <el-button v-if="row.fingerprint" link type="primary" @click="openConnectionDetails(row)">连接资料</el-button>
          <el-button v-if="row.status !== 'preparing'" link type="primary" @click="openInventory(row)">收件清单</el-button>
        </template>
      </el-table-column>
    </el-table>
    <section v-if="inventoryReceiver" v-loading="inventoryBusy" aria-label="接收端收件清单" class="receiver-inventory">
      <div class="receiver-actions">
        <h4>{{ inventoryReceiver.name }} · 收件清单</h4>
        <el-button size="small" @click="closeInventory">关闭清单</el-button>
      </div>
      <el-form class="receiver-actions" @submit.prevent="readInventory(inventoryPath)">
        <el-input v-model="inventoryPath" aria-label="接收目录相对路径" maxlength="1024" placeholder="留空查看接收根目录" />
        <el-button native-type="submit" :loading="inventoryBusy">查看目录</el-button>
        <el-button v-if="inventory?.path" @click="readInventory(inventory.path.split('/').slice(0, -1).join('/'))">上一级</el-button>
      </el-form>
      <el-alert v-if="inventoryError" :title="inventoryError" type="error" :closable="false" />
      <template v-if="inventory">
        <p><code>/payload{{ inventory.path ? '/' + inventory.path : '' }}</code> · {{ formatPanelDateTime(inventory.observed_at) }}</p>
        <el-alert v-if="inventory.truncated || inventory.skipped" type="info" :closable="false"
          :title="[inventory.truncated ? '仅检查了目录中的前 250 项' : '', inventory.skipped ? `跳过了 ${inventory.skipped} 项链接、特殊文件或无法核对的条目` : ''].filter(Boolean).join('。')" />
        <el-table :data="inventory.entries" empty-text="没有可显示的收件" row-key="name" max-height="350">
          <el-table-column label="名称" min-width="160">
            <template #default="{ row }">
              <el-button v-if="row.directory" link type="primary" @click="openInventoryChild(row)">{{ row.name }}</el-button>
              <span v-else>{{ row.name }}</span>
            </template>
          </el-table-column>
          <el-table-column label="大小" width="115">
            <template #default="{ row }">{{ row.directory ? '目录' : row.bytes.toLocaleString('zh-CN') + ' B' }}</template>
          </el-table-column>
          <el-table-column label="修改时间" min-width="160">
            <template #default="{ row }">{{ formatPanelDateTime(row.modified_at) }}</template>
          </el-table-column>
        </el-table>
      </template>
    </section>
    <template v-if="selected">
      <dl class="receiver-peer">
        <dt>接收地址</dt><dd>{{ selected.peer.address }} · {{ selected.peer.port }}</dd>
        <dt>专用账户</dt><dd><code>{{ selected.peer.username }}</code></dd>
        <dt>接收目录</dt><dd><code>{{ selected.peer.root }}</code></dd>
        <dt>私有备份目录</dt><dd><code>{{ selected.peer.backup_root }}</code></dd>
        <dt>主机指纹</dt><dd><code>{{ selected.fingerprint }}</code></dd>
      </dl>
      <el-button @click="exportPairing(selected)">导出发送端连接资料</el-button>
    </template>
  </section>
</template>

<style scoped>
.files-receivers { display: grid; gap: 12px; }
.receiver-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.receiver-actions :deep(.el-button) { margin: 0; }
.receiver-fields { display: grid; grid-template-columns: repeat(auto-fit,minmax(min(100%,205px),1fr)); gap: 8px 16px; }
.receiver-peer { display: grid; grid-template-columns: max-content minmax(0,1fr); gap: 8px 16px; }
.receiver-peer dd { margin: 0; overflow-wrap: anywhere; }
.receiver-inventory { display: grid; gap: 8px; }
.receiver-inventory h4, .receiver-inventory p { margin: 0; overflow-wrap: anywhere; }
.receiver-inventory .receiver-actions { align-items: center; }
.receiver-inventory .el-input { width: min(295px,100%); }
</style>
