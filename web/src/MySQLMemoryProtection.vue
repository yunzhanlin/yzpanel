<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";

interface Protection {
  server_id: string;
  release_id: string;
  revision: string;
  enabled: boolean;
  effective_adjustment?: number;
}

const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  instance: string;
  release: string;
  active: boolean;
  running: boolean;
}>();
const emit = defineEmits<{ restart: [] }>();
const report = ref<Protection>();
const loading = ref(false);
const saving = ref(false);
const error = ref("");
const message = ref("");
const endpoint = computed(() => `/databases/instances/${props.instance}/memory-protection`);
const pending = computed(() => {
  const value = report.value;
  return value && typeof value.effective_adjustment === "number" &&
    value.enabled !== (value.effective_adjustment === -1000);
});
let generation = 0;

function validate(state: Protection) {
  if (state.server_id !== props.instance || state.release_id !== props.release ||
      !/^[a-f0-9]{32}$/.test(state.revision) || typeof state.enabled !== "boolean" ||
      state.effective_adjustment !== undefined && (!Number.isInteger(state.effective_adjustment) ||
      state.effective_adjustment < -1000 || state.effective_adjustment > 1000)) {
    throw new Error("返回的内存保护结果与当前 MySQL 实例不符。");
  }
  return state;
}

async function refresh() {
  const request = ++generation;
  report.value = undefined;
  error.value = message.value = "";
  saving.value = loading.value = false;
  if (!props.active) return;
  loading.value = true;
  try {
    const state = await props.api<Protection>(endpoint.value);
    if (request === generation) report.value = validate(state);
  } catch (cause) {
    if (request === generation) error.value = (cause as Error).message;
  } finally {
    if (request === generation) loading.value = false;
  }
}

async function change() {
  const previous = report.value;
  const request = generation;
  if (!previous || loading.value || saving.value || !props.active) return;
  saving.value = true;
  error.value = message.value = "";
  const enabled = !previous.enabled;
  try {
    await ElMessageBox.confirm(
      enabled
        ? "启用后，实例重启时将 MySQL 的内核 OOM 优先级设为 -1000。内存不足时，其他服务可能先被终止。"
        : "关闭后，实例将在下次重启时恢复系统默认的内存优先级。",
      enabled ? "启用 MySQL 内存保护" : "关闭 MySQL 内存保护",
      { type: "warning", confirmButtonText: "保存设置", cancelButtonText: "取消" },
    );
    if (request !== generation || !props.active || previous !== report.value) return;
    const reply = await props.api<Protection>(endpoint.value, "POST", {
      release_id: props.release, expected_revision: previous.revision, enabled,
    });
    if (request !== generation) return;
    const saved = validate(reply);
    if (saved.enabled !== enabled) throw new Error("未能核对保存结果，请刷新。");
    report.value = saved;
    message.value = "配置已保存，启动或重启实例后核对实际状态。";
  } catch (cause) {
    if (request === generation && cause !== "cancel" && cause !== "close") {
      report.value = undefined;
      error.value = (cause as Error).message;
    }
  } finally {
    if (request === generation) saving.value = false;
  }
}

watch([() => props.active, () => props.instance, () => props.release], refresh, { immediate: true, flush: "sync" });
onBeforeUnmount(() => { ++generation; });
</script>

<template>
  <section aria-label="MySQL 内存保护" v-loading="loading">
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <el-alert v-else-if="message" :title="message" type="success" :closable="false" />
    <dl v-if="report" class="memory-summary">
      <dt>已保存设置</dt><dd>{{ report.enabled ? "已启用" : "已关闭" }}</dd>
      <dt>当前内核 OOM 调整值</dt>
      <dd>{{ report.effective_adjustment ?? (running ? "尚未核对" : "实例未运行") }}</dd>
      <dt>当前保护状态</dt>
      <dd>{{ report.effective_adjustment === undefined ? "待核对" : report.effective_adjustment === -1000 ? "已生效" : "未启用" }}</dd>
    </dl>
    <p v-if="pending">当前进程的优先级和已保存设置不同。重启实例后重新核对。</p>
    <div class="memory-actions">
      <el-button v-if="report" :loading="saving" :disabled="loading" type="primary" @click="change">
        {{ report.enabled ? "关闭内存保护" : "启用内存保护" }}
      </el-button>
      <el-button v-if="running && pending" :disabled="loading || saving" @click="emit('restart')">重启实例</el-button>
      <el-button :disabled="loading || saving" @click="refresh">刷新实际状态</el-button>
    </div>
  </section>
</template>

<style scoped>
.memory-summary { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 8px 16px; }
.memory-summary dd { margin: 0; }
.memory-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.memory-actions :deep(.el-button) { margin-left: 0; }
</style>
