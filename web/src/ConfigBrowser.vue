<script setup lang="ts">
import { computed, ref } from "vue";
import { configLines } from "./serviceMetrics";
const props = defineProps<{
  content: string;
  name: string;
  download?: string;
  searchLabel: string;
}>();
const query = ref(""),
  active = ref(false),
  wrap = ref(true);
const lines = computed(() =>
  configLines(props.content, query.value, active.value),
);
function download() {
  if (!props.download) return;
  const url = URL.createObjectURL(
    new Blob([props.content], { type: "text/plain;charset=utf-8" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = props.download;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
</script>
<template>
  <section class="config-reader">
    <div class="svc-tools">
      <el-input
        v-model="query"
        clearable
        :aria-label="searchLabel"
        placeholder="查找指令或路径"
        maxlength="120"
      />
      <el-checkbox v-model="active">隐藏注释与空行</el-checkbox>
      <el-checkbox v-model="wrap">自动换行</el-checkbox>
      <span>{{ lines.length }} 行</span>
      <el-button v-if="download" link type="primary" @click="download"
        >下载原文件</el-button
      >
    </div>
    <div class="source" :class="{ wrap }" tabindex="0" :aria-label="name">
      <div
        v-for="row in lines"
        :key="row.n"
        :class="{ comment: /^\s*[;#]/.test(row.line) }"
      >
        <span>{{ row.n }}</span
        ><code>{{ row.line }}</code>
      </div>
      <p v-if="!lines.length">没有匹配的配置行</p>
    </div>
  </section>
</template>
<style scoped>
.source {
  font:
    13px/1.7 ui-monospace,
    monospace;
  background: #17242e;
  color: #e0edf2;
  border-radius: 6px;
  padding: 10px 0;
  max-height: min(400px, 48vh);
  overflow: auto;
}
.source > div {
  display: grid;
  grid-template-columns: 54px minmax(0, 1fr);
}
.source span {
  margin-right: 12px;
  padding-right: 8px;
  border-right: 1px solid #364955;
  color: #93aab8;
  user-select: none;
  text-align: right;
}
.source code {
  white-space: pre;
  background: none;
  font: inherit;
  color: inherit;
  tab-size: 4;
}
.source.wrap code {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.source .comment {
  color: #8fc8a7;
}
.source > div:hover {
  background: #223845;
}
.source p {
  margin: 1em;
}
</style>
