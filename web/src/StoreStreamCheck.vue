<script setup lang="ts">
import { ref, watch } from "vue";
import { streamBasePath, streamWorkspace } from "./loadBalanceStream";

const props = defineProps<{ receipt?: object; read: (path: string) => Promise<unknown> }>();
const busy = ref(false);
const result = ref("");
watch(() => props.receipt, () => { result.value = ""; });

async function check() {
  const receipt = props.receipt;
  if (!receipt || busy.value) return;
  busy.value = true;
  result.value = "";
  try {
    const snapshot = streamWorkspace(await props.read(streamBasePath + "/workspace"));
    if (receipt !== props.receipt) return;
    const active = snapshot.entries.filter(entry => !entry.removed).length;
    result.value = ({
      running: active + " 个入口运行中",
      stopped: "已停止",
      empty: "未配置",
      "cold-boot-ready": active ? "待恢复" : "可配置",
      "busy-or-unknown": "状态待核对",
      degraded: "配置异常",
      unavailable: "暂不可用",
      unknown: "状态待核对",
    })[snapshot.state];
  } catch {
    if (receipt === props.receipt) result.value = "读取失败";
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <el-button size="small" :loading="busy" @click="check" title="只读核对 TCP/UDP 入口，不检查 HTTP/HTTPS 和后端连通性">
    <span aria-live="polite">{{ busy ? "核对中" : result ? "TCP/UDP · " + result : "核对 TCP/UDP" }}</span>
  </el-button>
</template>
