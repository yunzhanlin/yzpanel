<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";

type Exchange = { name: string; type: string; durable: boolean; auto_delete: boolean; internal: boolean };
type Binding = { source_name: string; destination_name: string; destination_kind: "queue" | "exchange"; routing_key: string; arguments: unknown };
type Topology = { project_id: string; virtual_host: string; observed_at: string; exchanges: Exchange[]; bindings: Binding[] };

const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  projectId: string;
  vhost: string;
}>();

const report = shallowRef<Topology>();
const loading = ref(false);
const error = ref("");
const tab = ref<"exchanges" | "bindings">("exchanges");
const search = ref("");
const page = ref(1);
const pageSize = 25;
let sequence = 0;

const exchangeName = (name: string) => name || "默认交换机";
const keyword = computed(() => search.value.trim().toLowerCase());
const exchanges = computed(() => (report.value?.exchanges ?? []).filter(row =>
  [exchangeName(row.name), row.type].some(text => text.toLowerCase().includes(keyword.value))));
const bindings = computed(() => (report.value?.bindings ?? []).filter(row =>
  [exchangeName(row.source_name), row.destination_kind === "exchange" ? exchangeName(row.destination_name) : row.destination_name, row.routing_key]
    .some(text => text.toLowerCase().includes(keyword.value))));
const visibleExchanges = computed(() => exchanges.value.slice((page.value - 1) * pageSize, page.value * pageSize));
const visibleBindings = computed(() => bindings.value.slice((page.value - 1) * pageSize, page.value * pageSize));
const total = computed(() => tab.value === "exchanges" ? exchanges.value.length : bindings.value.length);
watch([tab, search], () => { page.value = 1; });

async function load() {
  const ticket = ++sequence;
  const id = props.projectId, vhost = props.vhost;
  loading.value = Boolean(vhost);
  report.value = undefined;
  error.value = "";
  page.value = 1;
  if (!vhost) return;
  try {
    const query = new URLSearchParams({ vhost });
    const value = await props.api<Topology>("/docker/projects/" + id + "/rabbitmq-topology?" + query);
    if (ticket !== sequence) return;
    if (value.project_id !== id || value.virtual_host !== vhost || !Number.isFinite(Date.parse(value.observed_at)) ||
        !Array.isArray(value.exchanges) || !Array.isArray(value.bindings) ||
        value.exchanges.length > 1024 || value.bindings.length > 1024) {
      throw new Error("RabbitMQ 路由拓扑清单无法核对");
    }
    report.value = value;
  } catch (cause) {
    if (ticket === sequence) error.value = cause instanceof Error ? cause.message : "RabbitMQ 路由拓扑读取失败";
  } finally {
    if (ticket === sequence) loading.value = false;
  }
}

watch(() => props.vhost, () => { void load(); }, { immediate: true });
onBeforeUnmount(() => { sequence++; });
</script>

<template>
  <section aria-label="RabbitMQ 路由拓扑" :aria-busy="loading">
    <div class="rabbit-topology-controls">
      <el-tabs v-model="tab" aria-label="路由拓扑视图">
        <el-tab-pane name="exchanges" label="交换机" />
        <el-tab-pane name="bindings" label="绑定" />
      </el-tabs>
      <el-button :loading="loading" @click="load">刷新拓扑</el-button>
    </div>
    <el-alert v-if="error" role="alert" type="error" :closable="false" :title="error" />
    <p v-if="loading" role="status">正在读取所选虚拟主机的交换机和绑定…</p>
    <template v-if="report">
      <label class="rabbit-topology-search">
        <span>{{ tab === "exchanges" ? "交换机名称或类型" : "交换机、目标或路由键" }}</span>
        <el-input v-model="search" maxlength="255" clearable aria-label="搜索路由拓扑" />
      </label>
      <p role="status">{{ total }} 项 · 读取时间 {{ formatPanelDateTime(report.observed_at) }}</p>
      <div v-if="tab === 'exchanges' && visibleExchanges.length" class="rabbit-topology-table">
        <table aria-label="RabbitMQ 交换机">
          <thead><tr><th scope="col">名称</th><th scope="col">类型</th><th scope="col">持久化</th><th scope="col">自动删除</th><th scope="col">仅内部</th></tr></thead>
          <tbody><tr v-for="row in visibleExchanges" :key="row.name">
            <th scope="row">{{ exchangeName(row.name) }}</th><td>{{ row.type }}</td>
            <td>{{ row.durable ? "是" : "否" }}</td><td>{{ row.auto_delete ? "是" : "否" }}</td><td>{{ row.internal ? "是" : "否" }}</td>
          </tr></tbody>
        </table>
      </div>
      <div v-else-if="tab === 'bindings' && visibleBindings.length" class="rabbit-topology-table">
        <table aria-label="RabbitMQ 绑定">
          <thead><tr><th scope="col">来源交换机</th><th scope="col">目标</th><th scope="col">目标类型</th><th scope="col">路由键</th><th scope="col">参数</th></tr></thead>
          <tbody><tr v-for="(row, index) in visibleBindings" :key="index">
            <th scope="row">{{ exchangeName(row.source_name) }}</th>
            <td>{{ row.destination_kind === "exchange" ? exchangeName(row.destination_name) : row.destination_name }}</td>
            <td>{{ row.destination_kind === "exchange" ? "交换机" : "队列" }}</td>
            <td>{{ row.routing_key || "—" }}</td>
            <td><details v-if="row.arguments && JSON.stringify(row.arguments) !== '[]' && JSON.stringify(row.arguments) !== '{}'">
              <summary>查看</summary><pre>{{ JSON.stringify(row.arguments, null, 2) }}</pre>
            </details><span v-else>—</span></td>
          </tr></tbody>
        </table>
      </div>
      <el-empty v-else :description="search ? '没有匹配的结果' : '当前没有记录'" :image-size="64" />
      <el-pagination v-if="total > pageSize" v-model:current-page="page" :page-size="pageSize" :total="total"
        layout="prev, pager, next" :pager-count="5" />
    </template>
  </section>
</template>

<style scoped>
.rabbit-topology-controls { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.rabbit-topology-search { display: grid; gap: 4px; }
.rabbit-topology-table { overflow: auto; margin: 12px 0; }
.rabbit-topology-table table { border-collapse: collapse; width: 100%; min-width: 520px; text-align: left; }
.rabbit-topology-table th, .rabbit-topology-table td { padding: 8px 10px; border-bottom: 1px solid var(--el-border-color-lighter); overflow-wrap: anywhere; }
.rabbit-topology-table pre { max-width: 320px; max-height: 140px; overflow: auto; }
</style>
