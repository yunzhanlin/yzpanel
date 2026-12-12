<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from "vue";

import ConfigBrowser from './ConfigBrowser.vue'
interface Snapshot {
  server_id: string;
  release_id: string;
  state: "ready" | "differs" | "unavailable";
  startup_port: number;
  file_port?: number;
  content?: string;
}

const props = defineProps<{
  server: { id: string; release_id: string; port: number };
  api: <T>(path: string) => Promise<T>;
}>();
const snapshot = ref<Snapshot>();
const error = ref("");
const loading = ref(false);
let sequence = 0;

async function refresh() {
  const operation = ++sequence;
  const { id, release_id: release, port } = props.server;
  snapshot.value = undefined;
  loading.value = true;
  error.value = "";
  try {
    const next = await props.api<Snapshot>(`/databases/instances/${id}/configuration`);
    if (operation !== sequence) return;
    if (next.server_id !== id || next.release_id !== release || next.startup_port !== port) {
      throw new Error("配置结果与当前实例不符，请刷新后重试");
    }
    snapshot.value = next;
  } catch (cause) {
    if (operation === sequence) error.value = (cause as Error).message;
  } finally {
    if (operation === sequence) loading.value = false;
  }
}

function download() {
  const value = snapshot.value;
  if (value?.state !== "ready" || !value.content || value.server_id !== props.server.id) return;
  const resource = URL.createObjectURL(new Blob([value.content], {type: "text/plain;charset=utf-8"}));
  const anchor = document.createElement("a");
  anchor.href = resource;
  anchor.download = `mysql-${value.server_id}-my.cnf`;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(resource), 1000);
}

watch(() => [props.server.id, props.server.port, props.server.release_id], refresh, {immediate: true});
onBeforeUnmount(() => { sequence++; });
</script>

<template>
  <section v-loading="loading" aria-label="MySQL 实例配置文件" class="mysql-configuration">
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <template v-else-if="snapshot?.state === 'ready'">
      <dl>
        <dt>配置文件端口</dt><dd>{{ snapshot.file_port }}</dd>
        <dt>启动端口</dt><dd>{{ snapshot.startup_port }}</dd>
      </dl>
      <p v-if="snapshot.file_port !== snapshot.startup_port">实例启动时使用已保存的启动端口。</p>
      <ConfigBrowser :content="snapshot.content||''" name="当前 my.cnf" search-label="查找 MySQL 配置"/>
      <el-button @click="download">下载 my.cnf</el-button>
    </template>
    <el-alert v-else-if="snapshot?.state === 'differs'" title="my.cnf 与受管配置有差异，请从服务器核对原文件" type="warning" :closable="false" />
    <el-alert v-else-if="snapshot" title="暂时无法核对当前实例配置文件" type="warning" :closable="false" />
    <el-button type="primary" :loading="loading" @click="refresh">刷新配置</el-button>
  </section>
</template>

<style scoped>
.mysql-configuration dl { display: grid; grid-template-columns: max-content 1fr; gap: 6px 14px; }
.mysql-configuration dd { margin: 0; }
.mysql-configuration pre {
  max-height: 340px;
  overflow: auto;
  padding: 12px;
  border: 1px solid var(--el-border-color);
  border-radius: 8px;
  background: var(--el-fill-color-light);
}
.mysql-configuration .el-alert { margin-bottom: 12px; }
</style>
