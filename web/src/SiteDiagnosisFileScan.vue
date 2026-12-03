<script setup lang="ts">
import { computed } from 'vue';
import { diagnosisFileScan } from './siteDiagnosisFileScan';
const props = defineProps<{ value: unknown; failed?: boolean }>();
const scan = computed(() => diagnosisFileScan(props.value, props.failed));
const tone = computed(() => scan.value.state === 'safe' ? 'success' : scan.value.state === 'failed' ? 'danger' : 'warning');
</script>
<template>
  <section class="diagnosis-files" aria-label="网站文件抽查明细">
    <el-tag :type="tone">{{ scan.label }}</el-tag>
    <p>{{ scan.detail }}</p>
    <template v-if="scan.findings.length">
      <p>已确认线索：{{ scan.findings.length }} 项</p>
      <div class="diagnosis-files-scroll" role="region" aria-label="文件抽查线索" tabindex="0">
        <table><thead><tr><th scope="col">文件或目录</th><th scope="col">级别</th><th scope="col">说明</th></tr></thead>
          <tbody><tr v-for="(finding,index) in scan.findings" :key="index"><td>{{ finding.path || '/' }}</td><td>{{ finding.severity === 'high' ? '高风险线索' : '需核对' }}</td><td>{{ finding.description }}</td></tr></tbody>
        </table>
      </div>
    </template>
  </section>
</template>
<style scoped>
.diagnosis-files{min-width:0}.diagnosis-files p{line-height:1.6;overflow-wrap:anywhere}.diagnosis-files-scroll{max-width:100%;overflow-x:auto}.diagnosis-files table{width:100%;border-collapse:collapse;min-width:420px}.diagnosis-files th,.diagnosis-files td{text-align:left;vertical-align:top;padding:8px;border:1px solid var(--el-border-color-lighter);overflow-wrap:anywhere}.diagnosis-files-scroll:focus-visible{outline:2px solid var(--el-color-primary);outline-offset:2px}
</style>
