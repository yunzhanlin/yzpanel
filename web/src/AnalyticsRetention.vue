<script setup lang="ts">
import { ElMessageBox } from "element-plus";
import { computed, onBeforeUnmount, ref, watch } from "vue";

interface StorageRows { count: number; bytes: number; expired: number }
interface Usage {
  site_id: string;
  revision: number;
  as_of: number;
  retention_days: number;
  replay_days: number;
  events: StorageRows;
  replay: StorageRows;
  can_clean: boolean;
}

const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  site: string;
  domain: string;
  revision: number;
}>();
const emit = defineEmits<{ cleaned: [] }>();
const endpoint = computed(() => `/analytics/sites/${props.site}/retention`);
const usage = ref<Usage>();
const busy = ref(false);
const confirming = ref(false);
const error = ref("");
const notice = ref("");
let generation = 0;

const numberFormat = new Intl.NumberFormat("zh-CN");
function formatBytes(bytes: number) {
  if (bytes < 1024) return numberFormat.format(bytes) + " B";
  const power = bytes < 1048576 ? 1 : 2;
  return numberFormat.format(bytes / 1024 ** power) + (power === 1 ? " KiB" : " MiB");
}

async function load(preserveNotice = false) {
  const request = ++generation;
  const site = props.site, path = endpoint.value;
  usage.value = undefined;
  error.value = "";
  if (!preserveNotice) notice.value = "";
  busy.value = true;
  try {
    const result = await props.api<Usage>(path);
    if (request !== generation) return;
    if (result.site_id !== site || result.revision !== props.revision) {
      throw new Error("已生效的保留设置已变更，请重新打开采集设置。");
    }
    usage.value = result;
  } catch (cause) {
    if (request === generation) error.value = (cause as Error).message;
  } finally {
    if (request === generation) busy.value = false;
  }
}

async function cleanup() {
  const snapshot = usage.value;
  if (!snapshot?.can_clean || !(snapshot.events.expired + snapshot.replay.expired) || confirming.value || busy.value) return;
  const request = generation, path = endpoint.value;
  confirming.value = true;
  try {
    await ElMessageBox.confirm(
      `清理 ${props.domain} 的过期统计记录？预览有 ${snapshot.events.expired} 条事件和 ${snapshot.replay.expired} 帧会话画面。操作不可恢复。`,
      "清理过期统计",
      { type: "warning", confirmButtonText: "确认清理", cancelButtonText: "取消" },
    );
  } catch {
    return;
  } finally {
    confirming.value = false;
  }
  if (request !== generation || usage.value !== snapshot) return;
  busy.value = true;
  error.value = "";
  notice.value = "";
  try {
    const result = await props.api<{ events_removed: number; replay_removed: number }>(path, "POST", {
      revision: snapshot.revision,
      as_of: snapshot.as_of,
    });
    if (request !== generation) return;
    notice.value = `已清理 ${result.events_removed} 条事件和 ${result.replay_removed} 帧会话画面。`;
    emit("cleaned");
    await load(true);
  } catch (cause) {
    if (request === generation) {
      error.value = (cause as Error).message;
      usage.value = undefined;
    }
  } finally {
    if (request === generation) busy.value = false;
  }
}

watch(() => [props.site, props.revision], () => void load(), { immediate: true });
onBeforeUnmount(() => { ++generation; });
</script>

<template>
  <section class="analytics-retention" aria-label="统计存储与保留">
    <header>
      <h4>统计存储与保留</h4>
      <el-button :loading="busy" :disabled="confirming" @click="load()">刷新用量</el-button>
    </header>
    <el-alert v-if="error" type="error" :title="error" :closable="false" />
    <p v-if="notice" role="status">{{ notice }}</p>
    <template v-if="usage">
      <el-descriptions :column="2" border>
        <el-descriptions-item label="统计事件">
          {{ numberFormat.format(usage.events.count) }} 条 · {{ formatBytes(usage.events.bytes) }} · 保留 {{ usage.retention_days }} 天
        </el-descriptions-item>
        <el-descriptions-item label="会话画面">
          {{ numberFormat.format(usage.replay.count) }} 帧 · {{ formatBytes(usage.replay.bytes) }} · 保留 {{ usage.replay_days }} 天
        </el-descriptions-item>
      </el-descriptions>
      <div class="analytics-retention-actions">
        <span>待清理 {{ numberFormat.format(usage.events.expired) }} 条事件和 {{ numberFormat.format(usage.replay.expired) }} 帧会话画面</span>
        <el-button v-if="usage.can_clean" type="danger" plain
          :disabled="busy || confirming || !(usage.events.expired + usage.replay.expired)" @click="cleanup">清理过期数据</el-button>
      </div>
      <p>用量按本站记录内容计算。清理后 SQLite 可复用相应空间，磁盘上的数据库文件大小可能暂时保持原样。</p>
    </template>
  </section>
</template>

<style scoped>
.analytics-retention{display:grid;gap:10px;margin:18px 0}
.analytics-retention header,.analytics-retention-actions{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.analytics-retention h4,.analytics-retention p{margin:0}
.analytics-retention p{color:var(--el-text-color-secondary)}
</style>
