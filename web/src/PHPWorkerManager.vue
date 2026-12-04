<script setup lang="ts">
import { onMounted, onBeforeUnmount, ref, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";

interface Worker {
  id: string; name: string; entry: string; arguments: string[];
  enabled: boolean; site_paused?: boolean; status: string; observed_release_id: string;
  pid?: number; invocation_id?: string; last_error?: string;
}
interface Operation { id: string; action: string; state: string; error?: string; worker?: Worker; }
const operation = ref<Operation | null>(null);
const automaticRebind = ref(false);
const actionLabels: Record<string, string> = { create: "创建", start: "启动", stop: "停止", restart: "重启", delete: "删除" };
let disposed = false;
onBeforeUnmount(() => { disposed = true; });
const props = defineProps<{
  siteId: string;
  phpVersion: string;
  siteStatus: string;
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
}>();
const workers = ref<Worker[]>([]), loading = ref(false), busy = ref(false), error = ref("");
const creating = ref(false), name = ref(""), entry = ref("artisan"), argumentsText = ref("queue:work");
const restart = ref("always"), memory = ref(256), tasks = ref(64), stop = ref(30);
const logVisible = ref(false), logText = ref(""), logName = ref("");
const base = `/sites/${props.siteId}/php-workers`;
async function load(resume = true) {
  loading.value = true; error.value = "";
  try {
    const data = await props.api<{ workers: Worker[]; operations: Operation[]; automatic_rebind: boolean }>(base);
    workers.value = data.workers; automaticRebind.value = data.automatic_rebind;
    if (resume && !busy.value) {
      const active = data.operations.find(v => v.state === "queued" || v.state === "running");
      if (active) { busy.value = true; void monitor(active).then(ok => { if (ok) return load(false); }).catch(e => { error.value = (e as Error).message; }).finally(() => { busy.value = false; }); }
      else { operation.value = data.operations[0] || null; if (operation.value?.state === "needs_attention" || operation.value?.state === "failed") error.value = operation.value.error || "上次操作中断，需要检查"; }
    }
  }
  catch (e) { error.value = (e as Error).message; }
  finally { loading.value = false; }
}
async function monitor(initial: Operation): Promise<boolean> {
  operation.value = initial;
  while (!disposed && (operation.value.state === "queued" || operation.value.state === "running")) {
    await new Promise(resolve => setTimeout(resolve, 750));
    if (disposed) return false;
    operation.value = await props.api<Operation>(`${base}/operations/${initial.id}/status`);
  }
  if (disposed) return false;
  if (operation.value.state !== "succeeded") throw new Error(operation.value.error || "操作未完成，请检查进程与日志");
  return true;
}
async function create() {
  busy.value = true; error.value = "";
  try {
    const submitted = await props.api<Operation>(base, "POST", {
      name: name.value, entry: entry.value,
      arguments: argumentsText.value === "" ? [] : argumentsText.value.split("\n"),
      restart_policy: restart.value, memory_mb: memory.value,
      tasks_max: tasks.value, stop_seconds: stop.value,
    });
    if (await monitor(submitted)) { creating.value = false; name.value = ""; ElMessage.success("PHP 进程已启动"); await load(false); }
  } catch (e) { const message = (e as Error).message; await load(false); error.value = message; }
  finally { busy.value = false; }
}
async function action(v: Worker, command: string) {
  busy.value = true; error.value = "";
  try { if (await monitor(await props.api<Operation>(`${base}/${v.id}/${command}`, "POST", {}))) await load(false); }
  catch (e) { const message = (e as Error).message; await load(false); error.value = message; }
  finally { busy.value = false; }
}
async function remove(v: Worker) {
  try {
    const { value } = await ElMessageBox.prompt(`输入进程名称「${v.name}」确认删除。网站文件会保留。`, "删除 PHP 进程", {
      inputValidator: (value: string) => value === v.name || "名称不匹配", confirmButtonText: "删除", cancelButtonText: "取消",
    });
    busy.value = true; error.value = "";
    if (await monitor(await props.api<Operation>(`${base}/${v.id}`, "DELETE", { confirm_name: value }))) await load(false);
  } catch (e) { if (e !== "cancel" && e !== "close") error.value = (e as Error).message; }
  finally { busy.value = false; }
}
async function logs(v: Worker) {
  error.value = "";
  try {
    logText.value = (await props.api<{ content: string }>(`${base}/${v.id}/logs`)).content;
    logName.value = v.name; logVisible.value = true;
  } catch (e) { error.value = (e as Error).message; }
}
const statusLabel: Record<string, string> = { running: "运行中", stopped: "已停止", failed: "失败", activating: "启动中", deactivating: "停止中", unknown: "未知" };
// A parent refresh can observe a completed website transaction while this
// pane remains open. Refresh the process inventory with the same binding.
watch(() => [props.phpVersion, props.siteStatus], () => {
  if (!busy.value) void load(false);
});
onMounted(() => load());
</script>

<template>
  <div class="php-workers app-management-surface" v-loading="loading">
    <el-alert v-if="busy && operation" :title="`${actionLabels[operation.action] || operation.action}操作${operation.state === 'queued' ? '排队中' : '执行中'}，可以关闭窗口，稍后打开查看结果。`" type="info" :closable="false" />
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <div class="worker-toolbar">
      <span>网站 PHP：{{ phpVersion ? phpVersion.replace("php-", "") : "未绑定" }}</span>
      <small v-if="operation && !busy" class="worker-outcome">最近{{ actionLabels[operation.action] || operation.action }}：{{ operation.state === 'succeeded' ? '已完成' : operation.state === 'needs_attention' ? '需要检查' : operation.state === 'resolved' ? '已处理' : '失败' }}</small>
      <el-button :disabled="busy" @click="load()">刷新</el-button>
      <el-button type="primary" :disabled="busy || !phpVersion || siteStatus !== 'running'" @click="creating = !creating">添加进程</el-button>
    </div>
    <el-form v-if="creating" label-position="top" @submit.prevent="create" class="worker-form">
      <el-form-item label="进程名称"><el-input v-model="name" maxlength="40" placeholder="例如：邮件队列" /></el-form-item>
      <el-form-item label="入口文件"><el-input v-model="entry" maxlength="256" placeholder="artisan、bin/console 或 worker.php" /></el-form-item>
      <el-form-item label="应用参数（每行一个，不需要引号）" class="worker-arguments"><el-input v-model="argumentsText" type="textarea" :rows="3" placeholder="queue:work&#10;--sleep=3&#10;--tries=3" /></el-form-item>
      <el-form-item label="重启策略"><el-select v-model="restart"><el-option label="退出后重启" value="always" /><el-option label="异常退出时重启" value="on-failure" /></el-select></el-form-item>
      <el-form-item label="内存上限（MB）"><el-input-number v-model="memory" :min="64" :max="2048" /></el-form-item>
      <el-form-item label="进程/线程上限"><el-input-number v-model="tasks" :min="16" :max="256" /></el-form-item>
      <el-form-item label="停止等待（秒）"><el-input-number v-model="stop" :min="5" :max="120" /></el-form-item>
      <div class="worker-form-actions"><el-button @click="creating = false" :disabled="busy">取消</el-button><el-button type="primary" native-type="submit" :loading="busy" :disabled="!name || !entry">创建并启动</el-button></div>
    </el-form>
    <el-table :data="workers" empty-text="暂无 PHP 常驻进程">
      <el-table-column label="进程名称" min-width="135"><template #default="{ row }"><strong>{{ row.name }}</strong><div class="worker-note">{{ row.entry }}</div></template></el-table-column>
      <el-table-column label="PHP / PID" min-width="125"><template #default="{ row }">{{ row.observed_release_id.replace('php-', '') }}<div class="worker-note">PID {{ row.pid || '—' }}</div></template></el-table-column>
      <el-table-column label="状态" min-width="110"><template #default="{ row }"><el-tag :type="row.status === 'running' ? 'success' : row.status === 'failed' ? 'danger' : 'info'">{{ row.site_paused ? '网站暂停' : statusLabel[row.status] || row.status }}</el-tag><div v-if="row.last_error" class="worker-note">{{ row.last_error }}</div></template></el-table-column>
      <el-table-column label="操作" min-width="230"><template #default="{ row }"><el-button link type="primary" :disabled="busy || (!row.enabled && siteStatus !== 'running')" @click="action(row, row.enabled ? 'stop' : 'start')">{{ row.enabled ? '停止' : '启动' }}</el-button><el-button link type="primary" :disabled="busy || siteStatus !== 'running'" @click="action(row, 'restart')">重启</el-button><el-button link type="primary" @click="logs(row)">日志</el-button><el-button link type="danger" :disabled="busy" @click="remove(row)">删除</el-button></template></el-table-column>
    </el-table>
    <el-dialog v-model="logVisible" :title="'PHP 进程日志 · ' + logName" width="min(850px, 95vw)" append-to-body><pre class="worker-log">{{ logText || '暂无日志' }}</pre></el-dialog>
  </div>
</template>

<style scoped>
.php-workers { display: grid; gap: 14px; min-width: 0; }
.worker-toolbar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.worker-outcome { color: #60718e; }
.worker-toolbar span { margin-right: auto; color: #60718e; }
.worker-form { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0 20px; padding: 18px; border: 1px solid #e4eaf2; border-radius: 6px; }
.worker-arguments, .worker-form-actions { grid-column: 1 / -1; }
.worker-arguments small, .worker-note { color: #78869b; font-size: 12px; margin-top: 5px; overflow-wrap: anywhere; }
.worker-form-actions { display: flex; justify-content: flex-end; }
.worker-form :deep(.el-select), .worker-form :deep(.el-input-number) { width: 100%; }
.worker-log { max-height: 60vh; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; padding: 16px; background: #151b22; color: #d4e2ef; border-radius: 5px; }
@media (max-width: 600px) { .worker-form { grid-template-columns: minmax(0, 1fr); padding: 12px; } }
</style>
