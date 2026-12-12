<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from "vue";
import { userAuditPage, type AuditRead, type UserAuditPage } from "./userAuditLog";

const props = defineProps<{ actor: string; api: AuditRead }>();
const emit = defineEmits<{ close: [] }>();
const page = ref<UserAuditPage>();
const error = ref("");
const loading = ref(false);
const previousCursors = ref<string[]>([]);
const cursor = ref("");
let request: AbortController | undefined;

async function read(before: string, history: string[]) {
  request?.abort();
  const current = new AbortController();
  request = current;
  const actor = props.actor;
  loading.value = true;
  error.value = "";
  page.value = undefined;
  cursor.value = before;
  previousCursors.value = history;
  const query = new URLSearchParams({actor});
  if (before) query.set("before_id", before);
  try {
    const result = await props.api<unknown>(`/audit?${query}`, "GET", undefined, undefined, current.signal);
    if (current.signal.aborted) return;
    const verified = userAuditPage(result, actor, before);
    if (!verified) throw new Error("日志身份或分页顺序无法核对，请重新读取。");
    page.value = verified;
  } catch (cause) {
    if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : String(cause);
  } finally {
    if (!current.signal.aborted) loading.value = false;
  }
}
function next() {
  const before = page.value?.next_before_id;
  if (before) void read(before, [...previousCursors.value, cursor.value]);
}
function previous() {
  const before = previousCursors.value.at(-1);
  if (before !== undefined) void read(before, previousCursors.value.slice(0, -1));
}
watch(() => props.actor, () => { void read("", []); }, { immediate: true, flush: "sync" });
onBeforeUnmount(() => request?.abort());
</script>

<template>
  <section class="user-audit-log" aria-label="账户操作日志" :aria-busy="loading">
    <header class="user-audit-heading">
      <h3>{{ actor }} 的操作日志</h3>
      <div>
        <el-button :disabled="loading" @click="read('', [])">刷新日志</el-button>
        <el-button @click="emit('close')">关闭日志</el-button>
      </div>
    </header>
    <small>按日志记录中的操作人名称查询。历史记录保留当时的名称。</small>
    <p v-if="loading" role="status">正在读取操作日志…</p>
    <el-alert v-else-if="error" type="error" :closable="false" :title="error" />
    <el-table v-else-if="page" :data="page.entries" row-key="id" empty-text="没有该操作人的审计记录">
      <el-table-column prop="created_at" label="时间" min-width="190" />
      <el-table-column prop="action" label="操作" min-width="170" />
      <el-table-column prop="target" label="对象" min-width="120" />
      <el-table-column prop="result" label="结果" min-width="145" />
    </el-table>
    <nav v-if="previousCursors.length || page?.next_before_id" aria-label="操作日志分页">
      <el-button :disabled="loading || !previousCursors.length" @click="previous">上一页</el-button>
      <el-button :disabled="loading || !page?.next_before_id" @click="next">下一页</el-button>
    </nav>
  </section>
</template>

<style scoped>
.user-audit-log { display: grid; gap: 10px; border-top: 1px solid var(--panel-border, #dce5ed); padding-top: 16px; }
.user-audit-heading { display: flex; align-items: center; flex-wrap: wrap; justify-content: space-between; gap: 8px; }
.user-audit-heading h3 { margin: 0; overflow-wrap: anywhere; }
</style>
