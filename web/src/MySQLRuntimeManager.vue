<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { ElMessageBox } from "element-plus";
import { databaseServiceView, type DatabaseServiceObservation, type DatabaseServiceRecord } from "./databaseServiceState";
import { formatPanelDateTime } from "./panelTime";

interface Server extends DatabaseServiceRecord { name: string }
interface Instance extends DatabaseServiceObservation { socket: string; data_dir: string; system_user: string }
interface Inventory { servers: Server[]; actual: { servers: Instance[] } }
interface Connections { sampled_at: string; connections: { server_id: string; clients: number }[] }
const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  onJob: (id: string) => Promise<void>;
}>();
const emit = defineEmits<{ databases: [] }>();
const visible = ref(false), busy = ref(false), actionBusy = ref(false);
const selected = ref(""), tab = ref("service"), error = ref(""), connectionsError = ref("");
const inventory = ref<Inventory>(), connections = ref<Connections>();
let epoch = 0;
const current = computed(() => inventory.value?.servers.find(item => item.id === selected.value));
const observation = computed(() => inventory.value?.actual.servers.find(item => item.id === selected.value));
const service = computed(() => current.value ? databaseServiceView(current.value, observation.value, !!inventory.value) : undefined);
const connection = computed(() => connections.value?.connections.find(item => item.server_id === selected.value));
const stateNames = {running:"运行正常",stopped:"已停止",creating:"创建中",attention:"需核对"};

async function refresh(preferredRelease = "") {
  const request = ++epoch;
  busy.value = true;
  error.value = connectionsError.value = "";
  inventory.value = connections.value = undefined;
  try {
    const result = await props.api<Inventory>("/databases");
    if (request !== epoch) return;
    inventory.value = result;
    if (!result.servers.some(item => item.id === selected.value)) {
      selected.value = result.servers.find(item => item.release_id === preferredRelease)?.id || result.servers[0]?.id || "";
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

function inspect(preferredRelease = "") {
  selected.value = "";
  tab.value = "service";
  visible.value = true;
  void refresh(preferredRelease);
}
function close() {
  ++epoch;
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
onBeforeUnmount(close);
defineExpose({ inspect });
</script>

<template>
  <el-dialog v-model="visible" title="MySQL · 实例管理" width="min(860px, 95vw)" class="app-management-surface" :close-on-click-modal="false" @close="close">
    <div class="mysql-runtime-toolbar">
      <el-select v-model="selected" aria-label="MySQL 实例" placeholder="选择 MySQL 实例" filterable :disabled="busy || actionBusy">
        <el-option v-for="row in inventory?.servers || []" :key="row.id" :value="row.id" :label="`${row.name} · ${row.release_id}`" />
      </el-select>
      <el-button :loading="busy" :disabled="actionBusy" @click="refresh()">刷新状态</el-button>
      <el-button @click="visible = false; emit('databases')">数据库管理</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <div v-loading="busy" class="mysql-runtime-content">
      <el-tabs v-if="current" v-model="tab">
        <el-tab-pane name="service" label="服务">
          <el-tag v-if="service" :type="service.state === 'running' ? 'success' : service.state === 'attention' ? 'warning' : 'info'">{{ stateNames[service.state] }}</el-tag>
          <p v-if="service?.detail" role="status">{{ service.detail }}</p>
          <dl class="mysql-runtime-properties">
            <dt>实例</dt><dd>{{ current.name }}</dd>
            <dt>安装版本</dt><dd>{{ current.release_id }}</dd>
            <dt>实际版本</dt><dd>{{ observation?.version || '待核对' }}</dd>
            <dt>服务账户</dt><dd>{{ observation?.system_user || '待核对' }}</dd>
          </dl>
          <el-button v-for="item in service?.actions || []" :key="item.action" :disabled="actionBusy || busy" @click="operate(item.action, item.label)">{{ item.label }}</el-button>
          <el-button v-if="service?.state === 'running'" :disabled="actionBusy || busy" @click="operate('restart', '重启')">重启</el-button>
        </el-tab-pane>
        <el-tab-pane name="endpoint" label="端口与存储">
          <dl class="mysql-runtime-properties">
            <dt>面板记录端口</dt><dd>{{ current.port }}</dd>
            <dt>实际端口</dt><dd>{{ observation?.port ?? '待核对' }}</dd>
            <dt>Unix 套接字</dt><dd>{{ observation?.socket || '待核对' }}</dd>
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
      </el-tabs>
      <el-empty v-else-if="inventory" description="尚无受管 MySQL 实例，可进入数据库管理创建" :image-size="64" />
    </div>
    <template #footer><el-button @click="visible = false">关闭</el-button></template>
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
</style>
