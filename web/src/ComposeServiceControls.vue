<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { ElMessageBox } from "element-plus";

type Action = "start" | "stop" | "restart";

const props = defineProps<{
  project: { id: string; name: string; state?: string };
  serviceName: string;
  impact: string;
  busy?: boolean;
}>();
const emit = defineEmits<{ service: [action: Action]; logs: [] }>();
const confirming = ref(false);
const running = computed(() => props.project.state === "running");
const stopped = computed(() => props.project.state === "stopped");
let active = true;

function permitted(action: Action) {
  return active && !props.busy && (action === "start" ? stopped.value : running.value);
}

async function act(action: Action) {
  if (confirming.value || !permitted(action)) return;
  const id = props.project.id;
  confirming.value = true;
  try {
    if (action !== "start") {
      const label = action === "stop" ? "停止" : "重启";
      await ElMessageBox.confirm(`${label}「${props.project.name}」${props.impact}`, `${label} ${props.serviceName}`,
        { type: "warning", confirmButtonText: label, cancelButtonText: "取消" });
    }
    if (props.project.id === id && permitted(action)) emit("service", action);
  } catch {
    // A cancelled confirmation leaves the current project untouched.
  } finally {
    confirming.value = false;
  }
}

onBeforeUnmount(() => { active = false; });
</script>

<template>
  <section v-if="project.state" class="compose-service-controls" :aria-label="serviceName + ' 服务操作'">
    <el-tag :type="running ? 'success' : 'info'">{{ running ? '运行中' : stopped ? '已停止' : '暂无容器' }}</el-tag>
    <el-button v-if="stopped" type="primary" :disabled="busy || confirming" @click="act('start')">启动</el-button>
    <el-button v-if="running" :disabled="busy || confirming" @click="act('restart')">重启</el-button>
    <el-button v-if="running" type="warning" plain :disabled="busy || confirming" @click="act('stop')">停止</el-button>
    <el-button v-if="running || stopped" :disabled="busy || confirming" @click="emit('logs')">服务日志</el-button>
  </section>
</template>

<style scoped>
.compose-service-controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 12px; }
.compose-service-controls .el-button { margin: 0; }
</style>
