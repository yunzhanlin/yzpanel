<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from "vue";

interface Mount {
  path: string;
  read_only: boolean;
}
interface Reference {
  id: string;
  name: string;
  project?: string;
  state: string;
  mounts: Mount[];
}
interface Report {
  volume: string;
  containers: Reference[];
}
const props = defineProps<{
  volume: string;
  api: <T>(path: string) => Promise<T>;
}>();

const report = ref<Report>();
const loading = ref(false);
const error = ref("");
let sequence = 0;

const states: Record<string, string> = {
  created: "已创建", running: "运行中", paused: "已暂停", restarting: "重启中",
  removing: "移除中", exited: "已停止", dead: "已失效",
};
function stateName(state: string) {
  return Object.hasOwn(states, state) ? states[state] : "待核对";
}

async function refresh() {
  const name = props.volume;
  const ticket = ++sequence;
  report.value = undefined;
  error.value = "";
  loading.value = true;
  try {
    const data = await props.api<Report>("/docker/volumes/" + encodeURIComponent(name) + "/references");
    if (ticket !== sequence) return;
    if (data?.volume !== name || !Array.isArray(data.containers)) throw Error("Docker 卷引用回执不匹配");
    report.value = data;
  } catch {
    if (ticket === sequence) error.value = "无法核对该卷的引用，请刷新后重试。";
  } finally {
    if (ticket === sequence) loading.value = false;
  }
}
watch(() => props.volume, refresh, { immediate: true, flush: "sync" });
onBeforeUnmount(() => { sequence++; });
</script>

<template>
  <section class="volume-references" aria-label="Docker 卷引用">
    <div class="volume-heading">
      <strong>{{ volume }}</strong>
      <el-button :disabled="loading" @click="refresh">刷新引用</el-button>
    </div>
    <p v-if="loading" role="status">正在读取 Docker 卷引用…</p>
    <p v-else-if="error" role="alert">{{ error }}</p>
    <template v-else-if="report">
      <p v-if="!report.containers.length" role="status">本次核对未发现容器引用该卷。</p>
      <ul v-else class="container-references" aria-label="引用该卷的容器">
        <li v-for="item in report.containers" :key="item.id">
          <div class="volume-heading">
            <strong>{{ item.name }}</strong>
            <span>{{ stateName(item.state) }}</span>
          </div>
          <small v-if="item.project">Compose 项目 {{ item.project }}</small>
          <ul class="mount-list">
            <li v-for="(mount, index) in item.mounts" :key="index">
              <code>{{ mount.path }}</code><span>{{ mount.read_only ? "只读" : "读写" }}</span>
            </li>
          </ul>
        </li>
      </ul>
    </template>
  </section>
</template>

<style scoped>
.volume-references{min-width:0}
.volume-heading,.mount-list li{display:flex;align-items:center;justify-content:space-between;gap:12px}
.volume-heading strong,.mount-list code{overflow-wrap:anywhere;min-width:0}
.volume-heading span,.mount-list span{white-space:nowrap}
.container-references,.mount-list{padding:0;margin:0;list-style:none}
.container-references{max-height:58vh;overflow:auto;margin-top:12px}
.container-references>li{border-top:1px solid var(--el-border-color-lighter);padding:9px 0}
.mount-list{margin-top:6px}
.mount-list li{padding:3px 0}
</style>
