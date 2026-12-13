<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { formatPanelDateTime } from "./panelTime";

type Event = { time: string; ip: string; method: string; result: "success" | "failed" };
type Report = { from: string; to: string; truncated: boolean; events: Event[] };
const props = defineProps<{ api: <T>(path: string) => Promise<T> }>();
const report = ref<Report>();
const loading = ref(false);
const error = ref("");
const filter = ref("");
const resultFilter = ref("");
const method = ref("");
let disposed = false;
const labels = {
  publickey: "公钥", password: "密码", "keyboard-interactive": "键盘交互",
  "keyboard-interactive/pam": "键盘交互（PAM）", hostbased: "主机认证", "gssapi-with-mic": "GSSAPI",
} as const;
const rows = computed(() => report.value?.events.filter(event =>
  (!resultFilter.value || event.result === resultFilter.value) &&
  (!method.value || event.method === method.value) && event.ip.toLowerCase().includes(filter.value.trim().toLowerCase())) || []);

const failures = computed(() => rows.value.filter(row => row.result === "failed").length);
const sources = computed(() => new Set(rows.value.map(row => row.ip.toLowerCase())).size);
async function refresh() {
  if (loading.value || disposed) return;
  loading.value = true;
  report.value = undefined;
  error.value = "";
  try {
    const data = await props.api<Report>("/security/ssh/auth-events");
    if (disposed) return;
    const from = Date.parse(data?.from), to = Date.parse(data?.to);
    if (to - from !== 86400000 || typeof data?.truncated !== "boolean" ||
        !Array.isArray(data.events) || data.events.length > 250 ||
        data.events.some(row => !row || !Number.isFinite(Date.parse(row.time)) ||
          Date.parse(row.time) < from || Date.parse(row.time) > to ||
          typeof row.ip !== "string" || !/^[\da-f:.]{2,45}$/i.test(row.ip) ||
          !Object.hasOwn(labels, row.method) || !["success", "failed"].includes(row.result))) {
      throw new Error("SSH 登录日志无法核对");
    }
    report.value = data;
  } catch (cause) {
    if (!disposed) error.value = cause instanceof Error ? cause.message : "SSH 登录日志暂不可读取";
  } finally {
    if (!disposed) loading.value = false;
  }
}
onMounted(refresh);
onBeforeUnmount(() => { disposed = true; });
</script>

<template>
  <section class="ssh-auth-journal" aria-label="SSH 登录日志" :aria-busy="loading">
    <div class="ssh-auth-toolbar">
      <el-input v-model="filter" clearable aria-label="搜索来源地址" placeholder="搜索来源地址" maxlength="45" />
      <el-select v-model="resultFilter" placeholder="全部结果" aria-label="筛选认证结果">
        <el-option value="" label="全部结果" />
        <el-option value="success" label="认证通过" />
        <el-option value="failed" label="认证失败" />
      </el-select>
      <el-select v-model="method" placeholder="全部方式" aria-label="筛选认证方式">
        <el-option value="" label="全部方式"/>
        <el-option v-for="(label,key) in labels" :key="key" :value="key" :label="label"/>
      </el-select>
      <el-button @click="filter=resultFilter=method=''">重置</el-button>
      <el-button :loading="loading" @click="refresh">刷新登录日志</el-button>
    </div>
    <el-alert v-if="error" role="alert" type="error" :title="error" :closable="false" />
    <template v-else-if="report">
      <p role="status">{{ formatPanelDateTime(report.from) }} 至 {{ formatPanelDateTime(report.to) }} · {{ rows.length }} 条匹配 · 通过 {{rows.length-failures}} · 失败 {{failures}} · 来源地址 {{sources}} 个</p>
      <el-alert v-if="report.truncated" type="info" title="已达到日志读取上限，显示最近 250 条 SSH 服务日志中匹配的认证事件。" :closable="false" />
      <el-table :data="rows" max-height="360" empty-text="本次读取没有匹配的 SSH 认证事件">
        <el-table-column label="时间" min-width="165"><template #default="{ row }">{{ formatPanelDateTime(row.time) }}</template></el-table-column>
        <el-table-column label="来源地址" prop="ip" min-width="145" />
        <el-table-column label="认证方式" min-width="120"><template #default="{ row }">{{ labels[row.method as keyof typeof labels] }}</template></el-table-column>
        <el-table-column label="认证结果" min-width="110"><template #default="{ row }">
          <el-tag :type="row.result === 'success' ? 'success' : 'warning'">{{ row.result === 'success' ? '通过' : '失败' }}</el-tag>
        </template></el-table-column>
      </el-table>
    </template>
  </section>
</template>

<style scoped>
.ssh-auth-journal { display: grid; gap: 12px; }
.ssh-auth-toolbar { display: flex; flex-wrap: wrap; gap: 8px; }
.ssh-auth-toolbar :deep(.el-input) { width: min(250px, 100%); }
.ssh-auth-toolbar :deep(.el-select) { width: 145px; }
</style>
