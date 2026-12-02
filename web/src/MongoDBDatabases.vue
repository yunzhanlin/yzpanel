<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { formatPanelDateTime } from "./panelTime";

type Database = { name: string; size_on_disk_bytes: string; empty: boolean };
type DatabaseReport = { project_id: string; observed_at: string; databases: Database[] };

const props = defineProps<{
  api: <T>(path: string) => Promise<T>;
  project: { id: string; name: string };
}>();
const emit = defineEmits<{ close: [] }>();
const loading = ref(false);
const report = ref<DatabaseReport>();
const error = ref("");
const search = ref("");
const page = ref(1);
const pageSize = 25;
let sequence = 0;

const matches = computed(() => {
  const needle = search.value.trim().toLocaleLowerCase();
  return (report.value?.databases || []).filter(database => database.name.toLocaleLowerCase().includes(needle));
});
const pageRows = computed(() => matches.value.slice((page.value - 1) * pageSize, page.value * pageSize));
const formatBytes = (size: string) => BigInt(size).toLocaleString("zh-CN") + " B";

async function load() {
  if (loading.value) return;
  const ticket = ++sequence;
  loading.value = true;
  error.value = "";
  report.value = undefined;
  page.value = 1;
  try {
    const result = await props.api<DatabaseReport>(`/docker/projects/${props.project.id}/mongodb-databases`);
    if (ticket !== sequence) return;
    if (result.project_id !== props.project.id || !Number.isFinite(Date.parse(result.observed_at)) ||
      !Array.isArray(result.databases) || result.databases.some(database => typeof database.name !== "string" ||
        typeof database.empty !== "boolean" || typeof database.size_on_disk_bytes !== "string" ||
        !/^(0|[1-9][0-9]{0,19})$/.test(database.size_on_disk_bytes))) {
      throw new Error("MongoDB 数据库清单身份无法核对");
    }
    report.value = result;
  } catch (cause) {
    if (ticket === sequence) error.value = cause instanceof Error ? cause.message : "MongoDB 数据库读取失败";
  } finally {
    if (ticket === sequence) loading.value = false;
  }
}

onMounted(load);
onBeforeUnmount(() => { sequence++; });
</script>

<template>
  <el-dialog :model-value="true" :title="project.name + ' · MongoDB 数据库'" width="min(760px, 94vw)"
    append-to-body @update:model-value="(value: boolean) => { if (!value) emit('close'); }">
    <label class="database-search">
      <span>数据库名称</span>
      <el-input v-model="search" clearable maxlength="255" aria-label="搜索数据库" @input="page = 1" />
    </label>
    <el-alert v-if="error" role="alert" type="error" :closable="false" :title="error" />
    <p v-if="loading" role="status">正在读取 MongoDB 数据库…</p>
    <template v-if="report">
      <p role="status">{{ report.databases.length }} 个数据库 · 读取时间 {{ formatPanelDateTime(report.observed_at) }}</p>
      <div v-if="pageRows.length" class="database-overflow">
        <table aria-label="MongoDB 数据库清单">
          <thead><tr><th scope="col">数据库</th><th scope="col">磁盘占用</th><th scope="col">状态</th></tr></thead>
          <tbody><tr v-for="database in pageRows" :key="database.name">
            <th scope="row">{{ database.name }}</th>
            <td>{{ formatBytes(database.size_on_disk_bytes) }}</td>
            <td>{{ database.empty ? "空数据库" : "有数据" }}</td>
          </tr></tbody>
        </table>
      </div>
      <el-empty v-else :description="search.trim() ? '没有匹配的数据库' : '该实例还没有数据库'" :image-size="64" />
      <el-pagination v-if="matches.length > pageSize" v-model:current-page="page" :page-size="pageSize"
        :total="matches.length" layout="prev, pager, next" :pager-count="5" />
    </template>
    <template #footer>
      <el-button @click="emit('close')">关闭</el-button>
      <el-button type="primary" :loading="loading" @click="load">刷新数据库</el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.database-search { display: grid; gap: 4px; margin-bottom: 12px; }
.database-overflow { overflow-x: auto; margin: 12px 0; }
.database-overflow table { border-collapse: collapse; width: 100%; min-width: 340px; text-align: left; }
.database-overflow th, .database-overflow td { padding: 8px 10px; border-bottom: 1px solid var(--el-border-color-lighter); }
.database-overflow th { overflow-wrap: anywhere; }
.database-overflow td { font-variant-numeric: tabular-nums; }
</style>
