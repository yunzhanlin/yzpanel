<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";
import { formatPanelDateTime } from "./panelTime";

interface Instance {
  id: string;
  name: string;
  release_id: string;
  port: number;
  php_session_site_id?: string;
}
interface CacheConfiguration {
  max_memory_bytes: number;
  eviction_policy: string;
  aof_enabled: boolean;
}
interface Configuration {
  instance_id: string;
  release_id: string;
  port: number;
  php_session_site_id?: string;
  checked_at: string;
  revision?: string;
  configured: CacheConfiguration;
  effective?: CacheConfiguration & { max_clients: number };
}
const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  instance?: Instance;
}>();
const emit = defineEmits<{ close: [] }>();
const result = ref<Configuration>();
const busy = ref(false), saving = ref(false), confirming = ref(false), error = ref(""), notice = ref("");
const memoryDraft = ref<number>();
const policyDraft = ref("");
const allPolicies = ["allkeys-lru", "allkeys-lfu", "allkeys-random", "volatile-lru", "volatile-lfu", "volatile-random", "volatile-ttl", "noeviction"];
const policies = computed(() => props.instance?.php_session_site_id ? ["noeviction"] : allPolicies);
const bytesPerMiB = 1024 * 1024;
const editable = computed(() => /^[a-f0-9]{64}$/.test(result.value?.revision ?? ""));
const canSave = computed(() => {
  const maxMemory = memoryDraft.value;
  const original = result.value?.configured;
  return editable.value && !!original && maxMemory !== undefined && Number.isInteger(maxMemory) &&
    maxMemory >= 32 && maxMemory <= 16384 && policies.value.includes(policyDraft.value) &&
    (maxMemory * bytesPerMiB !== original.max_memory_bytes || policyDraft.value !== original.eviction_policy);
});
let readSequence = 0;

async function refresh() {
  const sequence = ++readSequence, instance = props.instance;
  result.value = undefined;
  saving.value = false;
  confirming.value = false;
  error.value = "";
  notice.value = "";
  busy.value = !!instance;
  if (!instance) return;
  try {
    const out = await props.api<Configuration>(`/redis/instances/${instance.id}/configuration`);
    if (sequence !== readSequence || props.instance?.id !== instance.id) return;
    accept(out, instance);
  } catch (cause) {
    if (sequence === readSequence) error.value = cause instanceof Error ? cause.message : "Redis 配置读取失败";
  } finally {
    if (sequence === readSequence) busy.value = false;
  }
}

function accept(out: Configuration, expected: Instance) {
  if (out.instance_id !== expected.id || out.release_id !== expected.release_id || out.port !== expected.port || out.php_session_site_id !== expected.php_session_site_id) {
    throw new Error("返回的配置与该 Redis 实例不一致");
  }
  result.value = out;
  memoryDraft.value = out.configured.max_memory_bytes / bytesPerMiB;
  policyDraft.value = out.configured.eviction_policy;
}

async function save() {
  const instance = props.instance;
  const current = result.value;
  if (!instance || !current?.revision || !canSave.value || saving.value || confirming.value) return;
  const sequence = readSequence, maxMemory = memoryDraft.value, policy = policyDraft.value;
  confirming.value = true;
  try {
    await ElMessageBox.confirm(
      "保存后，下次启动 Redis 时应用。内存达到上限后，Redis 会按所选策略淘汰键或拒绝新增写入。",
      "保存 Redis 启动配置",
      { confirmButtonText: "保存启动配置", cancelButtonText: "取消", type: "warning" },
    );
  } catch {
    return;
  } finally {
    if (sequence === readSequence) confirming.value = false;
  }
  if (sequence !== readSequence || props.instance?.id !== instance.id) return;
  saving.value = true;
  notice.value = "";
  error.value = "";
  try {
    const out = await props.api<Configuration>(`/redis/instances/${instance.id}/configuration`, "POST", {
      release_id: instance.release_id,
      expected_revision: current.revision,
      max_memory_mb: maxMemory,
      eviction_policy: policy,
    });
    if (sequence !== readSequence || props.instance?.id !== instance.id) return;
    if (out.configured.max_memory_bytes !== Number(maxMemory) * bytesPerMiB || out.configured.eviction_policy !== policy) {
      throw new Error("未能核对 Redis 启动配置，请重新读取。");
    }
    accept(out, instance);
    notice.value = "启动配置已保存。可在实例列表重启，然后核对生效值。";
  } catch (cause) {
    if (sequence === readSequence) error.value = cause instanceof Error ? cause.message : "Redis 配置保存失败";
  } finally {
    if (sequence === readSequence) saving.value = false;
  }
}

watch(() => props.instance, refresh, { immediate: true, flush: "sync" });
onBeforeUnmount(() => { readSequence++; });

function memory(config: CacheConfiguration) {
  return config.max_memory_bytes === 0 ? "无限制" : `${config.max_memory_bytes.toLocaleString("zh-CN")} 字节`;
}
const aof = (config: CacheConfiguration) => config.aof_enabled ? "启用" : "关闭";
const rows = computed(() => {
  if (!result.value) return [];
  const { configured, effective } = result.value;
  return [
    { parameter: "最大内存", startup: memory(configured), live: effective ? memory(effective) : undefined, difference: !!effective && configured.max_memory_bytes !== effective.max_memory_bytes },
    { parameter: "淘汰策略", startup: configured.eviction_policy, live: effective?.eviction_policy, difference: !!effective && configured.eviction_policy !== effective.eviction_policy },
    { parameter: "AOF 持久化", startup: aof(configured), live: effective ? aof(effective) : undefined, difference: !!effective && configured.aof_enabled !== effective.aof_enabled },
    { parameter: "最大连接数", startup: "由 Redis 与系统资源确定", live: effective?.max_clients.toLocaleString("zh-CN"), difference: false },
  ];
});
</script>

<template>
  <el-dialog :model-value="!!instance" :title="`${instance?.name || 'Redis'} · 配置核对`" width="min(650px, 96vw)" destroy-on-close @update:model-value="(visible: boolean) => { if (!visible) emit('close'); }">
    <section v-loading="busy" class="configuration-content" aria-label="Redis 配置核对">
      <el-alert v-if="error" :title="error" type="error" :closable="false" />
      <el-alert v-if="notice" :title="notice" type="success" :closable="false" />
      <template v-if="result">
        <p>Redis {{ result.release_id.replace("redis-", "") }} · 127.0.0.1:{{ result.port }}</p>
        <el-alert v-if="!result.effective" title="已核对启动配置，当前运行值无法确认。" type="warning" :closable="false" />
        <el-table :data="rows">
          <el-table-column prop="parameter" label="参数" min-width="85" />
          <el-table-column prop="startup" label="启动配置" min-width="125" />
          <el-table-column label="当前生效" min-width="105">
            <template #default="{ row }">
              <el-tag v-if="row.difference" type="warning" aria-label="与启动配置不同">{{ row.live }}</el-tag>
              <span v-else>{{ row.live ?? "待核对" }}</span>
            </template>
          </el-table-column>
        </el-table>
        <p>核对时间 {{ formatPanelDateTime(result.checked_at) }}</p>
        <el-form v-if="editable" class="configuration-settings" label-position="top">
          <el-form-item label="最大内存（MiB）">
            <el-input-number v-model="memoryDraft" aria-label="最大内存（MiB）" :min="32" :max="16384" :step="1" :precision="0" :disabled="saving || confirming" />
          </el-form-item>
          <el-form-item label="淘汰策略">
            <el-select v-model="policyDraft" aria-label="淘汰策略" :disabled="saving || confirming">
              <el-option v-for="policy in policies" :key="policy" :label="policy" :value="policy" />
            </el-select>
          </el-form-item>
        </el-form>
      </template>
    </section>
    <template #footer>
      <el-button :loading="busy" :disabled="saving || confirming" @click="refresh">重新核对</el-button>
      <el-button v-if="editable" type="primary" :disabled="busy || !canSave || confirming" :loading="saving" @click="save">保存启动配置</el-button>
      <el-button @click="emit('close')">关闭</el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.configuration-content { min-height: 80px; }
.configuration-settings { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
.configuration-settings :deep(.el-input-number), .configuration-settings :deep(.el-select) { width: 100%; }
</style>
