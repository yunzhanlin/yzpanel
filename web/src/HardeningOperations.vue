<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import { formatPanelDateTime } from "./panelTime";

interface Entry { id: number; actor: string; action: string; target: string; result: string; created_at: string }
interface AuditPage { entries: Entry[]; next_before_id: string }
const props = defineProps<{ api: <T>(path: string) => Promise<T> }>();
const actionNames: Record<string, string> = {
  "software.install": "安装系统加固",
  "software.configure": "应用系统加固配置",
  "software.recover": "恢复原加固配置",
  "software.uninstall": "卸载系统加固",
  "software.update": "更新系统加固",
  "software_update": "更新系统加固",
  "security.fail2ban.unban": "解除 SSH 封禁",
  "system-hardening.file-mode.requested": "提交文件权限修复",
  "system-hardening.file-mode.repaired": "核对文件权限修复",
  "system-hardening.file-protect.requested": "提交文件写保护",
  "system-hardening.file-protect.verified": "核对文件已锁定",
  "system-hardening.file-release.requested": "提交解除文件写保护",
  "system-hardening.file-release.verified": "核对文件已解锁",
};
const resultNames: Record<string, string> = {
  queued: "已排队",
  success: "成功",
  succeeded: "成功",
  failed: "失败",
  cancelled: "已取消",
  needs_attention: "需要处理",
};
function targetName(row: Entry) {
  if (row.action === "security.fail2ban.unban") return row.target.slice(5);
  return row.action.startsWith("system-hardening.file-") ? row.target : "系统加固";
}

function operationResult(row: Entry) {
  if (row.action.startsWith("system-hardening.file-") && row.action.endsWith(".requested")) return "已提交";
  if (row.action.startsWith("system-hardening.file-") && row.action.endsWith(".verified") && row.result === "kernel") return "内核已核对";
  return resultNames[row.result] ?? row.result;
}

const rows = ref<Entry[]>([]);
const next = ref("");
const error = ref("");
const busy = ref(false);
let mounted = true;

async function load(before = "") {
  if (busy.value || !mounted) return;
  busy.value = true;
  error.value = "";
  try {
    const query = before ? "?before_id=" + encodeURIComponent(before) : "";
    const page = await props.api<AuditPage>("/software/system-hardening/operations" + query);
    if (!mounted) return;
    if (!Array.isArray(page?.entries) || page.entries.length > 50 || typeof page.next_before_id !== "string" ||
        page.entries.some(row => !Number.isSafeInteger(row.id) || row.id <= 0 || !Object.hasOwn(actionNames, row.action) ||
          typeof row.actor !== "string" || typeof row.target !== "string" || typeof row.result !== "string" ||
          !Number.isFinite(Date.parse(row.created_at))) ||
        page.next_before_id !== "" && page.next_before_id !== String(page.entries.at(-1)?.id)) {
      throw new Error("系统加固操作日志回执无法核对");
    }
    rows.value = before ? [...rows.value, ...page.entries] : page.entries;
    next.value = page.next_before_id;
  } catch (cause) {
    if (mounted) error.value = cause instanceof Error ? cause.message : "系统加固操作日志暂不可用";
  } finally {
    if (mounted) busy.value = false;
  }
}

onMounted(() => load());
onUnmounted(() => { mounted = false; });
</script>

<template>
  <section aria-label="系统加固操作日志" :aria-busy="busy">
    <div class="operation-toolbar">
      <el-button :loading="busy" @click="load()">刷新操作日志</el-button>
      <el-button v-if="next" :disabled="busy" @click="load(next)">加载较早记录</el-button>
    </div>
    <el-alert v-if="error" role="alert" type="error" :title="error" :closable="false" />
    <el-table :data="rows" row-key="id" max-height="450" :empty-text="busy ? '正在读取操作日志' : '当前没有操作记录'">
      <el-table-column label="时间" min-width="165">
        <template #default="{ row }">{{ formatPanelDateTime(row.created_at) }}</template>
      </el-table-column>
      <el-table-column prop="actor" label="操作者" min-width="120" />
      <el-table-column label="操作" min-width="170">
        <template #default="{ row }">{{ actionNames[row.action] }}</template>
      </el-table-column>
      <el-table-column label="对象" min-width="185">
        <template #default="{ row }">{{ targetName(row) }}</template>
      </el-table-column>
      <el-table-column label="结果" min-width="100">
        <template #default="{ row }">{{ operationResult(row) }}</template>
      </el-table-column>
    </el-table>
  </section>
</template>

<style scoped>
.operation-toolbar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; }
.operation-toolbar > .el-button { margin-left: 0; }
</style>
