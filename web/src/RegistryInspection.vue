<script setup lang="ts">
import { computed, ref } from "vue";
import { normalizeStoreSearch } from "./storeSearch";

const props = defineProps<{
  app: { id: string; version: string; provider: string; capabilities: string[] };
  status?: {
    installed: boolean; installed_runtime_version?: string; installed_package_version?: string; installed_version?: string; state_known?: boolean; version_known?: boolean;
    instances?: { id: string; version?: string; update_available?: boolean }[];
  };
}>();
const providers: Record<string, string> = { runtime: "原生运行环境", compose: "Docker Compose", "panel-module": "面板模块" };
const query = ref("");
const capabilities = computed(() => (props.app.capabilities || []).filter(item =>
  normalizeStoreSearch(item).includes(normalizeStoreSearch(query.value))));
const version = computed(() => {
  const status = props.status;
  if (!status || status.state_known === false) return "待核对";
  if (!status.installed) return "未安装";
  return status.installed_runtime_version || status.installed_package_version ||
    (status.version_known ? status.installed_version : undefined) || "待核对";
});
</script>
<template>
  <section class="registry-inspection" aria-label="版本与实例">
    <el-descriptions :column="1" border size="small">
      <el-descriptions-item label="部署方式">{{ providers[app.provider] || app.provider }}</el-descriptions-item>
      <el-descriptions-item label="本机版本">{{ version }}</el-descriptions-item>
      <el-descriptions-item label="仓库版本">{{ app.version }}</el-descriptions-item>
    </el-descriptions>
    <el-table v-if="status?.state_known !== false && status?.instances?.length" :data="status.instances" max-height="240" size="small">
      <el-table-column label="实例 ID" prop="id" show-overflow-tooltip />
      <el-table-column label="实例版本"><template #default="{ row }">{{ row.version || '待核对' }}
        <el-tag v-if="row.update_available" type="warning" size="small">可更新</el-tag>
      </template></el-table-column>
    </el-table>
    <el-input v-model="query" clearable placeholder="筛选应用功能" aria-label="筛选应用功能" />
    <ul v-if="capabilities.length"><li v-for="item in capabilities" :key="item">{{ item }}</li></ul>
    <p v-else>{{ query ? '没有匹配的功能' : '暂无功能说明' }}</p>
  </section>
</template>
<style scoped>
.registry-inspection { font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.registry-inspection .el-input { margin-top: 12px; }
.registry-inspection ul { padding-inline-start: 20px; line-height: 1.7; }
</style>
