<script setup lang="ts">
import { ref, watch, onUnmounted } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";

interface Quota {
  project: number;
  used_bytes: number;
  limit_kib: number;
}
const props = defineProps<{
  siteId: string;
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
}>();
const current = ref<Quota>();
const limit = ref<number>();
const loading = ref(false);
const error = ref("");
let revision = 0;
const endpoint = () => `/sites/${props.siteId}/settings/quota`;
async function read() {
  const token = ++revision;
  loading.value = true;
  current.value = undefined;
  error.value = "";
  try {
    const result = await props.api<Quota>(endpoint());
    if (revision !== token) return;
    current.value = result;
    limit.value = Math.ceil(result.limit_kib / 1024);
  } catch (e) {
    if (revision === token) error.value = e instanceof Error ? e.message : "读取配额失败";
  } finally {
    if (revision === token) loading.value = false;
  }
}
watch(() => props.siteId, read, { immediate: true });
onUnmounted(() => { revision++ });
defineExpose({fill(value:number){
  if(!current.value||loading.value||value<1||value*1048576<current.value.used_bytes)return false;
  limit.value=value;
  return true;
}});
async function apply() {
  const before = current.value, value = limit.value, token = revision;
  if (!before || loading.value || value == null || !Number.isInteger(value) || value < 0 || value > 104857600) return;
  if (value && value * 1048576 < before.used_bytes) return ElMessage.warning("配额不能低于已用空间");
  const text = value ? `设置为 ${value} MiB` : "解除磁盘限额";
  try {
    await ElMessageBox.confirm(`项目 ${before.project} 将${text}，确认立即生效？`, "确认磁盘配额", { type: "warning" });
  } catch { return; }
  if (token !== revision || loading.value) return;
  loading.value = true;
  try {
    const saved = await props.api<Quota>(endpoint(), "POST", {
      project: before.project, expected_kib: before.limit_kib, limit_mib: value,
    });
    if (token !== revision) return;
    if (saved.project !== before.project || saved.limit_kib !== value * 1024) throw Error("配额回读不一致");
    current.value = saved;
    ElMessage.success("磁盘配额已更新");
  } catch (e) {
    if (token === revision) {
      current.value = undefined;
      error.value = e instanceof Error ? e.message : "设置失败，请刷新核对";
    }
  } finally {
    if (token === revision) loading.value = false;
  }
}
</script>
<template>
  <section aria-label="磁盘配额">
    <h4>磁盘配额 <el-button link type="primary" :loading="loading" @click="read">刷新配额</el-button></h4>
    <p v-if="error" class="settings-help" role="status">{{ error }}</p>
    <el-form v-else-if="current" label-width="98px" class="website-control-form" :disabled="loading">
      <el-form-item label="项目用量">
        项目 {{ current.project }} · 已用 {{ (current.used_bytes / 1048576).toFixed(2) }} MiB /
        {{ current.limit_kib ? current.limit_kib / 1024 + ' MiB' : '不限' }}
      </el-form-item>
      <el-form-item label="硬限额">
        <el-input-number v-model="limit" :min="0" :max="104857600" :precision="0" aria-label="磁盘限额 MiB" />
        <span class="website-unit">MiB，0 表示不限</span>
      </el-form-item>
      <el-form-item>
        <el-button type="primary" :disabled="limit == null || limit * 1024 === current.limit_kib" @click="apply">应用磁盘配额</el-button>
      </el-form-item>
    </el-form>
  </section>
</template>
