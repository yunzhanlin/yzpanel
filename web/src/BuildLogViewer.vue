<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef } from "vue";
import { Refresh } from "@element-plus/icons-vue";
import { buildAttemptKey, buildAttemptLabels, createBuildLogReader, emptyBuildLogState, type BuildAttempt, type BuildLogTarget } from "./buildLogReader";
import { formatPanelDateTime } from "./panelTime";
const props = defineProps<{ api: <T>(path: string, method?: string, body?: unknown) => Promise<T> }>();
const visible = ref(false), autoRefresh = ref(true), snapshot = shallowRef(emptyBuildLogState());
const reader = createBuildLogReader(path => props.api(path), state => { snapshot.value = state; });
const selected = computed(() => snapshot.value.attempts.find(row => buildAttemptKey(row) === snapshot.value.selected));
const busy = computed(() => snapshot.value.historyLoading || snapshot.value.logLoading);
const time = (value: string | number) => Number.isFinite(new Date(value).getTime()) ? formatPanelDateTime(value) : "时间未记录";
const attemptTime = (row: BuildAttempt) => row.steps.at(-1)?.time || "";
const attemptLabel = (row: BuildAttempt) => `${row.current ? "当前" : "历史"} · ${buildAttemptLabels[row.state]} · ${time(attemptTime(row))} · ${row.attempt_id ? row.attempt_id.slice(-8) : "旧任务（无编号）"}`;
const statusType = (state: string) => state === "succeeded" ? "success" : state === "failed" ? "danger" : state === "needs_attention" ? "warning" : "info";
async function open(target: BuildLogTarget) { visible.value = true; autoRefresh.value = true; await reader.open(target); }
function close() { visible.value = false; reader.close(); }
let timer: ReturnType<typeof setInterval>;
onMounted(() => { timer = setInterval(() => {
  if (visible.value && autoRefresh.value && !busy.value && selected.value?.current && ["queued", "running"].includes(selected.value.state)) void reader.refresh();
}, 30000); });
onUnmounted(() => { clearInterval(timer); reader.close(); });
defineExpose({ open, close });
</script>

<template>
  <el-drawer v-model="visible" title="构建记录与日志" size="760px" class="build-history-drawer" @close="close">
    <div class="build-history">
      <p v-if="snapshot.target" class="build-history-target">{{ snapshot.target.title }}</p>
      <p class="muted build-history-help">每次重试的记录与日志分别保留，可切换查看当时的结果。</p>
      <div class="build-history-toolbar">
        <label for="build-attempt-select">构建记录</label>
        <el-select id="build-attempt-select" :model-value="snapshot.selected" aria-label="选择构建记录" popper-class="build-attempt-options" :disabled="snapshot.historyLoading || !snapshot.attempts.length" @change="reader.select">
          <el-option v-for="row in snapshot.attempts" :key="buildAttemptKey(row)" :label="attemptLabel(row)" :value="buildAttemptKey(row)" />
        </el-select>
        <el-button :icon="Refresh" :loading="busy" @click="reader.refresh">刷新</el-button>
        <el-checkbox v-model="autoRefresh">当前运行记录每30秒刷新</el-checkbox>
      </div>
      <el-alert v-if="snapshot.historyError" :title="snapshot.historyError" type="error" :closable="false" show-icon />
      <el-skeleton v-else-if="snapshot.historyLoading && !snapshot.attempts.length" :rows="3" animated />
      <template v-if="selected">
        <div class="build-history-summary" :aria-busy="snapshot.historyLoading">
          <el-tag disable-transitions :type="statusType(selected.state)">{{ buildAttemptLabels[selected.state] }}</el-tag>
          <span>{{ selected.current ? "当前记录" : "历史记录" }} · {{ time(attemptTime(selected)) }}</span>
          <span v-if="selected.record_state !== selected.state" class="muted">原记录：{{ buildAttemptLabels[selected.record_state] }}</span>
        </div>
        <el-alert v-if="selected.error" :title="selected.error" type="warning" :closable="false" show-icon />
        <details class="build-history-details">
          <summary>执行步骤与记录信息</summary>
          <dl><dt>任务 ID</dt><dd>{{ snapshot.target?.id }}</dd><dt>尝试编号</dt><dd>{{ selected.attempt_id || "旧任务未记录编号" }}</dd><dt>记录 SHA-256</dt><dd>{{ selected.record_sha256 }}</dd></dl>
          <ol v-if="selected.steps.length"><li v-for="(step, index) in selected.steps.slice(-50)" :key="index"><time>{{ time(step.time) }}</time> {{ step.message }}</li></ol>
          <p v-else class="muted">该记录没有附加执行步骤。</p>
          <p v-if="selected.steps.length > 50" class="muted">仅显示最近50条执行步骤。</p>
        </details>
        <div class="build-history-log-heading"><strong>构建日志</strong><span class="muted">最近48 KB<span v-if="snapshot.readAt"> · {{ time(snapshot.readAt) }}读取</span></span></div>
        <el-alert v-if="snapshot.logError" :title="snapshot.logError" type="error" :closable="false" show-icon />
        <div v-else v-loading="snapshot.logLoading" class="build-history-log-wrap" :aria-busy="snapshot.logLoading">
          <pre class="code-block build-history-log" :class="{ 'build-history-message': !snapshot.path && !snapshot.logLoading }" tabindex="0" aria-label="所选构建记录的日志">{{ snapshot.logLoading ? "正在读取所选记录…" : snapshot.content || "该记录没有可显示的日志内容。" }}</pre>
        </div>
        <p v-if="snapshot.path" class="code-path">{{ snapshot.path }}</p>
      </template>
    </div>
  </el-drawer>
</template>

<style scoped>
.build-history { min-width: 0; }
.build-history-target { margin: 0 0 8px; font-size: 16px; font-weight: 600; overflow-wrap: anywhere; }
.build-history-help { margin: 0 0 18px; line-height: 1.7; }
.build-history-toolbar { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; align-items: center; gap: 10px; margin-bottom: 16px; }
.build-history-toolbar .el-checkbox { grid-column: 2 / -1; height: auto; white-space: normal; }
.build-history-toolbar .el-select { min-width: 0; width: 100%; }
.build-history-summary { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin: 16px 0; line-height: 1.6; }
.build-history-summary > span { overflow-wrap: anywhere; }
.build-history-details { margin: 16px 0; border: 1px solid var(--el-border-color-light); border-radius: 6px; padding: 12px; }
.build-history-details summary { cursor: pointer; color: var(--el-color-primary); }
.build-history-details dl { display: grid; grid-template-columns: 100px minmax(0, 1fr); gap: 10px; margin-bottom: 12px; }
.build-history-details dd { margin: 0; font-family: monospace; overflow-wrap: anywhere; }
.build-history-details ol { padding-left: 20px; line-height: 1.7; }
.build-history-details li { margin: 8px 0; overflow-wrap: anywhere; white-space: pre-wrap; }
.build-history-details time { color: var(--el-text-color-secondary); }
.build-history-log-heading { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; margin-top: 18px; }
.build-history-log-wrap { min-height: 130px; }
.build-history-log { margin: 10px 0; padding: 14px; min-height: 130px; max-height: 55dvh; white-space: pre; tab-size: 4; }
.build-history-message { white-space: pre-wrap; overflow-wrap: anywhere; }
:global(.build-attempt-options .el-select-dropdown__item) { height: auto; max-width: min(680px, calc(100vw - 24px)); white-space: normal; line-height: 1.7; padding-top: 6px; padding-bottom: 6px; overflow-wrap: anywhere; }
:global(html.dark .build-history-drawer .el-drawer__title) { color: var(--el-text-color-primary); }
@media(max-width: 480px) {
  .build-history-toolbar { grid-template-columns: minmax(0, 1fr) auto; }
  .build-history-toolbar > label, .build-history-toolbar .el-checkbox { grid-column: 1 / -1; }
  .build-history-details dl { grid-template-columns: minmax(0, 1fr); gap: 6px; }
  .build-history-details dd { margin-bottom: 8px; }
}
</style>
