<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
import { formatPanelDateTime } from "./panelTime";

type API = <T>(path: string, method?: string, body?: unknown, key?: string) => Promise<T>;
export interface SecurityRecoveryRecord { id: string; app: string; action: string; phase: string; updated_at: string }
export interface SecurityRecoveryPage {
  state: string; blocked: boolean; detail: string; current?: SecurityRecoveryRecord;
  records: SecurityRecoveryRecord[]; has_more: boolean; history_detail?: string;
}
const props = defineProps<{ api: API; appId: string }>();
const emit = defineEmits<{ state: [page: SecurityRecoveryPage | null] }>();
const page = ref<SecurityRecoveryPage | null>(null), loading = ref(false), error = ref("");
let generation = 0, disposed = false;
const rows = computed(() => page.value?.records.filter(row => row.app === props.appId) || []);
const appName = (id: string) => id === "system-hardening" ? "系统基线加固" : id === "intrusion-prevention" ? "SSH 防入侵" : "安全软件";
const actionName = (action: string) => ({ install: "安装", configure: "保存配置", uninstall: "卸载" }[action] || "修改");
const phaseName = (phase: string) => ({ prepared: "等待恢复", restored: "已恢复原状态", committed: "应用完成" }[phase] || "待核对");
async function refresh() {
  if (disposed) return;
  const epoch = ++generation;
  loading.value = true; error.value = "";
  try {
    const result = await props.api<SecurityRecoveryPage>("/software/security-recovery");
    if (disposed || epoch !== generation) return;
    if (!["ready", "pending", "applying", "unavailable", "needs_attention"].includes(result.state) || typeof result.blocked !== "boolean" || !Array.isArray(result.records)) throw new Error("恢复状态尚未通过核对，请稍后刷新");
    page.value = result; emit("state", result);
  } catch (e) { if (!disposed && epoch === generation) { error.value = e instanceof Error ? e.message : "恢复状态读取失败"; emit("state", null); } }
  finally { if (!disposed && epoch === generation) loading.value = false; }
}
defineExpose({ refresh });
onMounted(refresh);
onUnmounted(() => { disposed = true; ++generation; });
</script>

<template>
  <section class="security-recovery-info" aria-label="安全软件恢复记录">
    <div class="security-app-events-head"><strong>修改与恢复记录</strong><el-button size="small" :loading="loading" @click="refresh">刷新恢复状态</el-button></div>
    <el-alert v-if="error" type="error" :closable="false" :title="error" description="状态未核对前暂停新的修改。刷新只读取状态，不会重新执行原任务。" />
    <template v-else-if="page">
      <el-alert v-if="page.blocked" :type="page.state === 'unavailable' ? 'error' : 'warning'" :closable="false" :title="page.state === 'applying' ? '安全软件操作正在处理' : page.state === 'unavailable' ? '恢复状态需要核对' : '安全软件修改待恢复'" :description="page.detail" />
      <p v-if="page.blocked && page.current" class="security-app-detail">当前操作：{{ appName(page.current.app) }} · {{ actionName(page.current.action) }}<br />恢复记录：<code>{{ page.current.id }}</code></p>
      <p v-if="!rows.length" class="security-app-events-empty">{{ loading ? '正在读取恢复记录…' : '当前未显示该软件的修改或恢复记录' }}</p>
      <div v-else class="security-app-events-scroll"><table><thead><tr><th>操作</th><th>结果</th><th>更新时间</th></tr></thead><tbody><tr v-for="row in rows" :key="row.id"><td>{{ actionName(row.action) }}<br /><code :title="row.id">{{ row.id }}</code></td><td>{{ phaseName(row.phase) }}</td><td>{{ formatPanelDateTime(row.updated_at) }}</td></tr></tbody></table></div>
      <p v-if="rows.some(row => row.phase === 'restored')" class="security-app-events-note">已恢复表示撤回未完成的修改；原任务仍保留实际结果，不会自动重做。</p>
      <p v-if="page.history_detail" class="security-app-events-note">{{ page.history_detail }}</p>
      <small v-if="page.has_more" class="security-app-events-note">这里只显示当前读取范围的最近记录，更早记录仍保留在服务器。</small>
    </template>
  </section>
</template>

<style scoped>
.security-recovery-info { margin-top: 18px; border-top: 1px solid var(--panel-border, #e8edf3); padding-top: 14px; }
.security-recovery-info code { font-size: 10px; overflow-wrap: anywhere; }
</style>
