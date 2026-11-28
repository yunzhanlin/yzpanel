<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";

const props = defineProps<{
  job: { id: string; kind: string; state: string; updated_at: string; recovery_requested?: boolean };
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
}>();
const emit = defineEmits<{ required: [value: boolean]; changed: [] }>();
interface RecoveryStatus { required: boolean; can_recover: boolean; pending: boolean; message?: string }
const status = ref<RecoveryStatus | null>(null), error = ref(""), busy = ref(false);
const relevant = computed(() => ["switch_php", "configure_site", "enable_site", "disable_site", "archive_site", "restore_archive"].includes(props.job.kind)
  && (["failed", "needs_attention"].includes(props.job.state) || props.job.recovery_requested));
let epoch = 0;
let disposed = false, loading = false, timer: ReturnType<typeof setInterval>;
async function load() {
  if (disposed || loading) return;
  if (!relevant.value) { status.value = null; error.value = ""; emit("required", false); return; }
  loading = true;
  const currentEpoch = epoch;
  if (!status.value) emit("required", true);
  try {
    const result = await props.api<RecoveryStatus>(`/jobs/${props.job.id}/recovery`);
    if (disposed || currentEpoch !== epoch) return;
    status.value = result; error.value = "";
    emit("required", result.required);
  } catch (e) {
    if (!disposed && currentEpoch === epoch) { error.value = e instanceof Error ? e.message : "暂时无法核对原网站任务"; emit("required", true); }
  } finally { loading = false; if (!disposed && currentEpoch !== epoch) void load(); }
}
async function recover() {
  if (busy.value || !status.value?.can_recover) return;
  busy.value = true;
  try {
    await props.api(`/jobs/${props.job.id}/recover`, "POST", {});
    if (disposed) return;
    status.value = { required: true, can_recover: false, pending: true, message: "正在核对和恢复。关闭窗口后任务仍会继续。" };
    emit("required", true); emit("changed");
    ElMessage.success("已提交核对和恢复任务");
  } catch (e) {
    if (!disposed) error.value = e instanceof Error ? e.message : "提交恢复失败";
  } finally { busy.value = false; }
}
watch(() => [props.job.state, props.job.updated_at, props.job.recovery_requested], () => { epoch++; void load(); });
onMounted(() => { void load(); timer = setInterval(() => void load(), 5000); });
onBeforeUnmount(() => { disposed = true; clearInterval(timer); });
</script>

<template>
  <section v-if="relevant && (error || status?.required)" class="site-job-recovery">
    <el-alert :title="error || status?.message || '正在核对原网站任务'" :type="error ? 'error' : 'warning'" :closable="false" />
    <div class="recovery-actions">
      <el-button v-if="status?.can_recover && !error" type="primary" :loading="busy" @click="recover">核对并恢复</el-button>
      <el-tag v-if="status?.pending" type="warning">正在核对和恢复</el-tag>
      <el-button v-if="error" :disabled="busy" @click="load">重新核对</el-button>
    </div>
  </section>
</template>

<style scoped>
.site-job-recovery { margin: 16px 0; }
.recovery-actions { display: flex; gap: 8px; align-items: center; margin-top: 12px; flex-wrap: wrap; }
</style>
