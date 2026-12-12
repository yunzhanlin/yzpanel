<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";

interface Policy {
  release_id: string;
  revision: string;
  lifetime_seconds: number;
  collection_percent: number;
}

const props = defineProps<{
  release: string;
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
}>();
const policy = ref<Policy>();
const lifetime = ref<number>();
const collection = ref<number>();
const reading = ref(false);
const saving = ref(false);
const error = ref("");
const notice = ref("");
let generation = 0;

const valid = computed(() => boundedInteger(lifetime.value, 0, 2592000) && boundedInteger(collection.value, -1, 100));
const dirty = computed(() => policy.value &&
  (lifetime.value !== policy.value.lifetime_seconds || collection.value !== policy.value.collection_percent));

function boundedInteger(value: unknown, minimum: number, maximum: number): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= minimum && value <= maximum;
}

function accept(value: Policy, release: string) {
  if (value.release_id !== release || !/^[a-f0-9]{64}$/.test(value.revision) ||
      !boundedInteger(value.lifetime_seconds, 0, 2592000) || !boundedInteger(value.collection_percent, -1, 100)) {
    throw new Error("会话设置与当前 PHP 版本不匹配");
  }
  policy.value = value;
  lifetime.value = value.lifetime_seconds;
  collection.value = value.collection_percent;
}

async function refresh() {
  const request = ++generation, release = props.release;
  reading.value = true;
  saving.value = false;
  error.value = notice.value = "";
  policy.value = undefined;
  try {
    const out = await props.api<Policy>(`/php/runtime/${release}/session-policy`);
    if (generation === request) accept(out, release);
  } catch (cause) {
    if (generation === request) error.value = cause instanceof Error ? cause.message : "读取会话设置失败";
  } finally {
    if (generation === request) reading.value = false;
  }
}

async function save() {
  const current = policy.value, release = props.release, request = generation;
  const seconds = lifetime.value, percent = collection.value;
  if (!current || !dirty.value || !valid.value || saving.value || reading.value) return;
  saving.value = true;
  error.value = notice.value = "";
  try {
    await ElMessageBox.confirm(
      "该版本的新建和下次重启的 PHP-FPM 会采用此设置。超过阈值的空闲会话文件可在后续请求中清理。",
      "保存版本会话设置",
      { type: "warning", confirmButtonText: "保存设置", cancelButtonText: "取消" },
    );
    if (generation !== request || props.release !== release || current !== policy.value) return;
    const out = await props.api<Policy>(`/php/runtime/${release}/session-policy`, "PUT", {
      expected_revision: current.revision,
      lifetime_seconds: seconds,
      collection_percent: percent,
    });
    if (generation !== request) return;
    accept(out, release);
    notice.value = "已保存。可在「负载状态」中单独重启需要立即采用此设置的站点。";
  } catch (cause) {
    if (generation === request && cause instanceof Error) error.value = cause.message;
  } finally {
    if (generation === request) saving.value = false;
  }
}

watch(() => props.release, refresh, { immediate: true });
onBeforeUnmount(() => { generation++; });
</script>

<template>
  <section v-loading="reading" class="php-session-policy" aria-label="版本默认会话设置">
    <h4>版本默认会话设置</h4>
    <el-alert v-if="error" type="error" :title="error" :closable="false" />
    <el-alert v-if="notice" type="success" :title="notice" :closable="false" />
    <template v-if="policy">
      <el-form label-position="top" :disabled="saving">
        <div class="php-session-fields">
          <el-form-item label="空闲清理阈值（秒）">
            <el-input-number v-model="lifetime" :min="0" :max="2592000" :precision="0" aria-label="版本会话清理阈值" />
            <small>0 使用 PHP 默认值。站点单独设置的阈值优先。</small>
          </el-form-item>
          <el-form-item label="每次会话启动触发清理的概率（%）">
            <el-input-number v-model="collection" :min="-1" :max="100" :precision="0" aria-label="版本会话清理概率" />
            <small>-1 使用 PHP 默认值，0 关闭 PHP 自动清理。</small>
          </el-form-item>
        </div>
        <p>文件会话保存在各站点的私有目录。默认设置在各 PHP-FPM 池下次启动时加载。</p>
        <el-button type="primary" :loading="saving" :disabled="!dirty || !valid" @click="save">保存默认设置</el-button>
      </el-form>
    </template>
    <el-button v-else-if="error" :disabled="reading" @click="refresh">重新读取</el-button>
  </section>
</template>

<style scoped>
.php-session-policy { margin-bottom: 16px; padding: 14px 16px; border: 1px solid var(--el-border-color-lighter); border-radius: 8px; }
.php-session-policy h4 { margin: 0 0 14px; }
.php-session-policy .el-alert { margin-bottom: 10px; }
.php-session-fields { display: grid; gap: 0 20px; grid-template-columns: repeat(auto-fit, minmax(min(100%, 255px), 1fr)); }
.php-session-fields small { display: block; width: 100%; line-height: 1.5; }
.php-session-policy p, .php-session-fields small { color: var(--el-text-color-secondary); }
</style>
