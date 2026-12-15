<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { formatPanelDateTime } from "./panelTime";
import RabbitMQTopology from "./RabbitMQTopology.vue";

type Queue = {
  name: string;
  type: string;
  state: string;
  durable: boolean;
  messages_ready: number | null;
  messages_unacknowledged: number | null;
  consumers: number | null;
};

type QueueReport = {
  project_id: string;
  observed_at: string;
  virtual_hosts: string[];
  virtual_host: string;
  queues: Queue[];
};

type QueueType = "classic" | "quorum";
type DeclarationReport = {
  project_id: string;
  observed_at: string;
  virtual_host: string;
  name: string;
  type: QueueType;
  already_exists: boolean;
};

const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  project: { id: string; name: string };
}>();
const emit = defineEmits<{ close: [] }>();
const loading = ref(false);
const view = ref<"queues" | "topology">("queues");
const report = ref<QueueReport>();
const hosts = ref<string[]>([]);
const vhost = ref("/");
const search = ref("");
const page = ref(1);
const error = ref("");
let sequence = 0;
const pageSize = 25;

const createOpen = ref(false);
const declaring = ref(false);
const queueName = ref("");
const queueType = ref<QueueType>("classic");
const createNotice = ref("");
const createError = ref("");
const canDeclare = computed(() => {
  const name = queueName.value;
  return name.length > 0 && name === name.trim() && new TextEncoder().encode(name).length <= 255 &&
    !/^amq\.|^\.\.?$/u.test(name) && !/\p{Cc}/u.test(name) && vhost.value !== "." && vhost.value !== "..";
});

function openDeclare() {
  queueName.value = "";
  queueType.value = "classic";
  createError.value = "";
  createNotice.value = "";
  createOpen.value = true;
}

async function declareQueue() {
  if (declaring.value || loading.value || !canDeclare.value || !report.value || report.value.virtual_host !== vhost.value) return;
  const ticket = sequence;
  const input = {virtual_host: vhost.value, name: queueName.value, type: queueType.value};
  declaring.value = true;
  createError.value = "";
  try {
    const result = await props.api<DeclarationReport>(`/docker/projects/${props.project.id}/rabbitmq-queues`, "POST", input);
    if (ticket !== sequence) return;
    if (result.project_id !== props.project.id || result.virtual_host !== input.virtual_host || result.name !== input.name ||
        result.type !== input.type || typeof result.already_exists !== "boolean" || !Number.isFinite(Date.parse(result.observed_at))) {
      throw new Error("RabbitMQ 队列声明回执无法核对，请刷新队列");
    }
    createOpen.value = false;
    createNotice.value = result.already_exists ? `队列 ${result.name} 已存在` : `已核对队列 ${result.name}`;
    search.value = input.name;
  } catch (cause) {
    if (ticket === sequence) createError.value = cause instanceof Error ? cause.message : "RabbitMQ 队列声明失败";
    return;
  } finally {
    if (ticket === sequence) declaring.value = false;
  }
  await load();
}

const mode=ref("all"),auto=ref(false)
let timer:ReturnType<typeof setInterval>
function total(key:"messages_ready"|"messages_unacknowledged"|"consumers") {
  let sum=0
  for(const row of report.value?.queues??[]){
    const value=row[key]
    if(value===null||!Number.isSafeInteger(value)||value<0||!Number.isSafeInteger(sum+value))return "待核对"
    sum+=value
  }
  return count(sum)
}
const filtered = computed(() => {
  const needle = search.value.trim().toLocaleLowerCase();
  return (report.value?.queues || []).filter(queue => queue.name.toLocaleLowerCase().includes(needle)
    && (mode.value==="all" || mode.value==="ready" && (queue.messages_ready??0)>0
    || mode.value==="unacked" && (queue.messages_unacknowledged??0)>0
    || mode.value==="no-consumer" && queue.consumers===0 && (queue.messages_ready??0)>0
    || mode.value==="abnormal" && !["running","idle"].includes(queue.state)))
    .sort((a,b)=>(b.messages_ready??-1)-(a.messages_ready??-1)||a.name.localeCompare(b.name));
});
const pageRows = computed(() => filtered.value.slice((page.value - 1) * pageSize, page.value * pageSize));
const count = (value: number | null) => value === null ? "未知" : value.toLocaleString("zh-CN");
const stateNames: Record<string, string> = { running: "运行中", idle: "空闲", down: "离线", crashed: "异常", stopped: "已停止" };

function validReport(result: QueueReport, name: string) {
  return result.project_id === props.project.id && result.virtual_host === name &&
    Number.isFinite(Date.parse(result.observed_at)) && Array.isArray(result.virtual_hosts) &&
    result.virtual_hosts.length > 0 && Array.isArray(result.queues);
}

async function load(reloadHosts = false,background=false) {
  if (loading.value || declaring.value) return;
  const ticket = ++sequence;
  loading.value = true;
  error.value = "";
  if(!background){page.value = 1;report.value = undefined}
  const path = `/docker/projects/${props.project.id}/rabbitmq-queues`;
  try {
    if (reloadHosts || hosts.value.length === 0) {
      const inventory = await props.api<QueueReport>(`${path}?vhosts_only=1`);
      if (ticket !== sequence) return;
      if (!validReport(inventory, "") || inventory.queues.length !== 0) {
        throw new Error("RabbitMQ 虚拟主机清单身份无法核对");
      }
      hosts.value = inventory.virtual_hosts;
      if (!hosts.value.includes(vhost.value)) vhost.value = hosts.value[0];
    }
    const name = vhost.value;
    const params = new URLSearchParams({ queues_only: "1", vhost: name });
    const result = await props.api<QueueReport>(`${path}?${params}`);
    if (ticket !== sequence) return;
    if (!validReport(result, name) || result.virtual_hosts.length !== 1 || result.virtual_hosts[0] !== name) {
      throw new Error("RabbitMQ 队列报告身份无法核对");
    }
    report.value = result;
    page.value=Math.min(page.value,Math.max(1,Math.ceil(filtered.value.length/pageSize)))
  } catch (cause) {
    if(ticket===sequence){report.value=undefined;auto.value=false}
    if (ticket === sequence) error.value = cause instanceof Error ? cause.message : "RabbitMQ 队列读取失败";
  } finally {
    if (ticket === sequence) loading.value = false;
  }
}

onMounted(() => {
  void load()
  timer=setInterval(()=>{if(auto.value&&!document.hidden&&view.value==="queues"&&!createOpen.value&&!declaring.value&&!loading.value)void load(false,true)},10000)
});
onBeforeUnmount(() => { sequence++;clearInterval(timer) });
</script>

<template>
  <el-dialog :model-value="true" :title="project.name + ' · RabbitMQ 队列'" width="min(950px, 94vw)"
    append-to-body @update:model-value="(value: boolean) => { if (!value) emit('close'); }">
    <slot name="service" :pending="view !== 'queues' || declaring || createOpen || loading" />
    <nav class="queue-create-notice" aria-label="RabbitMQ 管理">
      <el-button :type="view === 'queues' ? 'primary' : 'default'" :aria-pressed="view === 'queues'" :disabled="loading || declaring"
        @click="view = 'queues'; load()">队列</el-button>
      <el-button :type="view === 'topology' ? 'primary' : 'default'" :aria-pressed="view === 'topology'" :disabled="loading || declaring || !hosts.length"
        @click="view = 'topology'; createOpen = false">路由拓扑</el-button>
    </nav>
    <div class="queue-filters">
      <label>
        <span>虚拟主机</span>
        <el-select v-model="vhost" aria-label="虚拟主机" :disabled="loading || declaring || !hosts.length" @change="createOpen = false; createNotice = ''; if (view === 'queues') load()">
          <el-option v-for="name in hosts" :key="name" :label="name" :value="name" />
        </el-select>
      </label>
      <label v-if="view==='queues'">
        <span>消息状态</span>
        <el-select v-model="mode" aria-label="消息状态" @change="page=1">
          <el-option v-for="m in [['all','全部队列'],['ready','待投递'],['unacked','未确认'],['no-consumer','积压且无消费者'],['abnormal','非运行或空闲']]" :key="m[0]" :value="m[0]" :label="m[1]"/>
        </el-select>
      </label>
      <label v-if="view === 'queues'">
        <span>队列名称</span>
        <el-input v-model="search" maxlength="255" clearable aria-label="搜索队列" @input="page = 1" />
      </label>
    </div>
    <RabbitMQTopology v-if="view === 'topology'" :api="api" :project-id="project.id" :vhost="vhost" />
    <template v-else>
      <dl v-if="report" class="queue-summary">
        <div><dt>队列</dt><dd>{{report.queues.length}}</dd></div>
        <div><dt>待投递</dt><dd>{{total('messages_ready')}}</dd></div>
        <div><dt>未确认</dt><dd>{{total('messages_unacknowledged')}}</dd></div>
        <div><dt>消费者</dt><dd>{{total('consumers')}}</dd></div>
      </dl>
      <el-checkbox v-model="auto" :disabled="createOpen||declaring">每 10 秒刷新</el-checkbox>
      <el-button v-if="report && !createOpen" class="queue-create-notice" @click="openDeclare">新建队列</el-button>
      <el-alert v-if="createNotice" class="queue-create-notice" type="success" :closable="false" :title="createNotice" />
      <form v-if="createOpen" class="queue-create" aria-label="声明 RabbitMQ 队列" @submit.prevent="declareQueue">
        <h3>在 {{ vhost }} 创建持久队列</h3>
        <div class="queue-filters">
          <label>
            <span>队列名称</span>
            <el-input v-model="queueName" aria-label="新队列名称" maxlength="255" :disabled="declaring" />
          </label>
          <label>
            <span>类型</span>
            <el-select v-model="queueType" aria-label="新队列类型" :disabled="declaring">
              <el-option label="Classic" value="classic" />
              <el-option label="Quorum" value="quorum" />
            </el-select>
          </label>
        </div>
        <el-alert v-if="createError" role="alert" type="error" :title="createError" :closable="false" />
        <div class="queue-create-actions">
          <el-button :disabled="declaring" @click="createOpen = false">取消</el-button>
          <el-button type="primary" native-type="submit" :loading="declaring" :disabled="!canDeclare || loading">创建</el-button>
        </div>
      </form>
      <el-alert v-if="error" role="alert" type="error" :closable="false" :title="error" />
      <p v-if="loading" role="status">正在读取 RabbitMQ 队列…</p>
      <template v-if="report">
        <p role="status">{{ filtered.length }} / {{ report.queues.length }} 个队列 · 按待投递数降序 · 读取时间 {{ formatPanelDateTime(report.observed_at) }}</p>
        <div v-if="pageRows.length" class="queue-overflow">
          <table aria-label="RabbitMQ 队列表">
            <thead><tr>
              <th scope="col">队列</th><th scope="col">状态</th><th scope="col">待投递</th>
              <th scope="col">未确认</th><th scope="col">消费者</th>
            </tr></thead>
            <tbody><tr v-for="queue in pageRows" :key="queue.name">
              <th scope="row">{{ queue.name }}<small>{{ queue.type }} · {{ queue.durable ? "持久" : "临时" }}</small></th>
              <td>{{ Object.hasOwn(stateNames, queue.state) ? stateNames[queue.state] : queue.state }}</td>
              <td>{{ count(queue.messages_ready) }}</td><td>{{ count(queue.messages_unacknowledged) }}</td>
              <td>{{ count(queue.consumers) }} <el-tag v-if="queue.consumers===0 && (queue.messages_ready??0)>0" type="warning">积压</el-tag></td>
            </tr></tbody>
          </table>
        </div>
        <el-empty v-else :description="search || mode!=='all' ? '没有匹配的队列' : '该虚拟主机还没有队列'" :image-size="64" />
        <el-pagination v-if="filtered.length > pageSize" v-model:current-page="page" :page-size="pageSize"
          :total="filtered.length" layout="prev, pager, next" :pager-count="5" />
      </template>
    </template>
    <template #footer>
      <el-button @click="emit('close')">关闭</el-button>
      <el-button v-if="view === 'queues'" type="primary" :loading="loading" :disabled="declaring" @click="load(true)">刷新队列</el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.queue-summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;padding:12px 0;border-block:1px solid var(--el-border-color-light)}
.queue-summary dt{color:var(--el-text-color-secondary);font-size:13px}
.queue-summary dd{font-size:18px;font-weight:600;margin:4px 0 0;font-variant-numeric:tabular-nums}
.queue-create, .queue-create-notice { margin-top: 10px; }
.queue-create { padding: 12px; border: 1px solid var(--el-border-color-lighter); border-radius: 8px; }
.queue-create h3 { margin: 0 0 10px; overflow-wrap: anywhere; }
.queue-create-actions { margin-top: 10px; display: flex; justify-content: flex-end; }
.queue-filters { display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr)); gap: 12px; }
.queue-filters label { display: grid; gap: 4px; }
.queue-overflow { overflow-x: auto; margin: 12px 0; }
.queue-overflow table { border-collapse: collapse; width: 100%; min-width: 440px; text-align: left; }
.queue-overflow th, .queue-overflow td { padding: 8px 10px; border-bottom: 1px solid var(--el-border-color-lighter); }
.queue-overflow td { font-variant-numeric: tabular-nums; }
.queue-overflow small { display: block; font-weight: normal; color: var(--el-text-color-secondary); }
</style>
