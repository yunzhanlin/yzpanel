<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from "vue";
import { ElMessageBox } from "element-plus";

type Status = { state: string; pid: number; release: string; revision: string; action: string };
const props = defineProps<{api: <T>(path:string, method?:string, body?:unknown)=>Promise<T>}>();
const emit = defineEmits<{ busy: [value:boolean]; changed: [] }>();
const status = ref<Status>();
const busy = ref(false);
const error = ref("");
const notice = ref("");
let alive = true;
const labels = { check:"检查配置", start:"启动", stop:"停止", restart:"重启", reload:"重载配置" };
const impacts = {
  start:"将启动此主机上的受管 Apache 服务。",
  stop:"所有使用 Apache 的网站将停止响应，直至重新启动服务。",
  restart:"所有使用 Apache 的网站可能短暂中断。",
  reload:"所有使用 Apache 的网站将重新加载当前配置。",
};
async function run(action?: keyof typeof labels) {
  if (busy.value || (action && !status.value)) return;
  const revision = status.value?.revision;
  busy.value = true;
  emit("busy", true);
  try {
    if (action && action !== "check") {
      try {
        await ElMessageBox.confirm(impacts[action], labels[action] + " Apache", {
          type:"warning", confirmButtonText:labels[action], cancelButtonText:"取消",
        });
      } catch { return; }
    }
    if (!alive) return;
    error.value = notice.value = "";
    const result = await props.api<Status>("/runtimes/apache/service", action ? "POST" : "GET",
      action ? {action, revision} : undefined);
    if (!alive) return;
    if (result.action !== (action ?? "") || !/^[a-f0-9]{64}$/.test(result.revision) ||
      !["active","inactive","failed"].includes(result.state) || !Number.isInteger(result.pid) ||
      (result.state === "active" ? result.pid < 2 : result.pid !== 0)) throw Error("服务状态无法核对");
    status.value = result;
    if (action) {
      notice.value = action === "check" ? "配置检查通过" : labels[action] + "完成，服务状态已核对";
      emit("changed");
    }
  } catch (cause) {
    status.value = undefined;
    error.value = cause instanceof Error ? cause.message : "无法核对 Apache 状态";
    emit("changed");
  } finally {
    busy.value = false;
    emit("busy", false);
  }
}
onMounted(()=>void run());
onBeforeUnmount(()=>{alive=false;});
</script>
<template>
  <section aria-label="Apache 服务控制">
    <p v-if="status">{{ status.release }} · {{ status.state === 'active' ? '主进程 PID ' + status.pid : status.state === 'inactive' ? '已停止' : '启动失败' }}</p>
    <div class="apache-actions">
      <el-button :disabled="busy" @click="run()">刷新状态</el-button>
      <template v-if="status">
        <el-button :disabled="busy" @click="run('check')">检查配置</el-button>
        <template v-if="status.state === 'active'">
          <el-button :disabled="busy" @click="run('reload')">重载配置</el-button>
          <el-button :disabled="busy" @click="run('restart')">重启</el-button>
          <el-button :disabled="busy" type="danger" plain @click="run('stop')">停止</el-button>
        </template>
        <el-button v-else type="primary" :disabled="busy" @click="run('start')">启动</el-button>
      </template>
    </div>
    <p v-if="busy" role="status">正在核对服务状态…</p>
    <p v-if="notice" role="status">{{notice}}</p>
    <el-alert v-if="error" type="error" :title="error" :closable="false"/>
  </section>
</template>
<style scoped>
.apache-actions {display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}
.apache-actions .el-button {margin:0}
</style>
