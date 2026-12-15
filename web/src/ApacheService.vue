<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from "vue";
import { ElMessageBox } from "element-plus";

type Tuning = { timeout:number; keep_alive:boolean; idle:number; requests:number; workers:number };
const draft=ref<Tuning>();
type Status = { tuning:Tuning; customized:boolean; state: string; pid: number; release: string; revision: string; action: string };
const props = defineProps<{api: <T>(path:string, method?:string, body?:unknown)=>Promise<T>}>();
const emit = defineEmits<{ busy: [value:boolean]; changed: [] }>();
const status = ref<Status>();
const busy = ref(false);
const error = ref("");
const notice = ref("");
let alive = true;
const labels = { tune:"保存并重载", "reset-tuning":"恢复默认", check:"检查配置", start:"启动", stop:"停止", restart:"重启", reload:"重载配置" };
const impacts = {
  tune:"将检查配置并重载所有 Apache 站点。重载验证失败时尝试恢复原配置。",
  "reset-tuning":"将移除面板写入的性能参数并重载 Apache。",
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
      action ? {action, revision, tuning:action==="tune" ? draft.value : undefined} : undefined);
    if (!alive) return;
    if (result.action !== (action ?? "") || !/^[a-f0-9]{64}$/.test(result.revision) ||
      !["active","inactive","failed"].includes(result.state) || !Number.isInteger(result.pid) ||
      (result.state === "active" ? result.pid < 2 : result.pid !== 0)) throw Error("服务状态无法核对");
    status.value = result;
    draft.value = result.tuning ? {...result.tuning} : undefined;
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
    <details v-if="status?.state==='active' && draft" class="apache-tuning">
      <summary>性能调整 · {{status.customized ? "已自定义" : "使用默认值"}}</summary>
      <el-form label-position="top" :disabled="busy">
        <el-form-item label="请求超时（秒）"><el-input-number v-model="draft.timeout" :min="1" :max="600" :precision="0"/></el-form-item>
        <el-form-item label="长连接"><el-switch v-model="draft.keep_alive"/></el-form-item>
        <el-form-item label="长连接超时（秒）"><el-input-number v-model="draft.idle" :min="1" :max="60" :precision="0"/></el-form-item>
        <el-form-item label="每连接最大请求数"><el-input-number v-model="draft.requests" :min="1" :max="10000" :precision="0"/></el-form-item>
        <el-form-item label="最大工作线程数"><el-input-number v-model="draft.workers" :min="25" :max="400" :step="25" step-strictly/></el-form-item>
      </el-form>
      <el-button type="primary" :disabled="busy" @click="run('tune')">保存并重载</el-button>
      <el-button :disabled="busy || !status.customized" @click="run('reset-tuning')">恢复默认</el-button>
    </details>
    <p v-if="busy" role="status">正在核对服务状态…</p>
    <p v-if="notice" role="status">{{notice}}</p>
    <el-alert v-if="error" type="error" :title="error" :closable="false"/>
  </section>
</template>
<style scoped>
.apache-tuning summary{cursor:pointer;margin:12px 0}
.apache-tuning .el-form{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:0 12px}
.apache-actions {display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}
.apache-actions .el-button {margin:0}
</style>
