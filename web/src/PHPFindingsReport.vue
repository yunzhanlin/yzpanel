<script setup lang="ts">
import { computed, ref, watch } from "vue";
import type { PHPScanFindingIdentity } from "./phpSecurity";

type Finding = PHPScanFindingIdentity & {
  line: number;
  severity: "high" | "warning";
  evidence: string;
};
type Scan = {
  site_id: string;
  scanned_php: number;
  findings: Finding[];
  findings_count: number;
  reviewed_hits?: number;
  checked_at: string;
  partial: boolean;
  interpretation?: string;
};
type Site = {id: string; name: string; domain: string};

const props = defineProps<{report: unknown; sites?: Site[]; busy?: boolean; exceptionControls?: boolean}>();
const emit = defineEmits<{ review: [finding: Finding]; exception: [finding: PHPScanFindingIdentity] }>();
const ruleNames: Record<string, string> = {
  "dynamic-evaluation": "动态代码执行",
  "encoded-code": "编码与解码",
  "command-execution": "调用系统命令",
  "unsafe-deserialization": "不可信反序列化",
  "untrusted-file-write": "写入或上传文件",
};
const scan = computed(() => {
  if (!props.report || typeof props.report !== "object") return undefined;
  const report = props.report as Scan;
  if (!/^[a-f0-9]{32}$/.test(report.site_id) || typeof report.site_id !== "string" ||
      !Number.isSafeInteger(report.scanned_php) || report.scanned_php < 0 ||
      typeof report.checked_at !== "string" || !Number.isFinite(Date.parse(report.checked_at)) ||
      typeof report.partial !== "boolean" || !Array.isArray(report.findings) ||
      report.findings.length > 500 || report.findings_count !== report.findings.length) return undefined;
  if (report.findings.some(finding => !finding || finding.site_id !== report.site_id ||
      typeof finding.path !== "string" || !finding.path || finding.path.length > 4096 ||
      !Number.isSafeInteger(finding.line) || finding.line < 1 ||
      !["high", "warning"].includes(finding.severity) || typeof finding.rule !== "string" ||
      !/^[a-z0-9-]{1,64}$/.test(finding.rule) || typeof finding.evidence !== "string" ||
      finding.evidence.length > 512 || typeof finding.sha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(finding.sha256))) return undefined;
  return report;
});
const site = computed(() => props.sites?.find(item => item.id === scan.value?.site_id));
const search = ref("");
const severity = ref("");
const offset = ref(0);
const limit = 20;
watch(() => props.report, () => { search.value = severity.value = ""; });
watch([search, severity, () => props.report], () => { offset.value = 0; }, { flush: "sync" });
const highCount = computed(() => scan.value?.findings.filter(row => row.severity === "high").length ?? 0);
const matches = computed(() => {
  const term = search.value.trim().toLowerCase();
  return scan.value?.findings.filter(finding =>
    (!severity.value || finding.severity === severity.value) &&
    (!term || [finding.path, finding.rule, ruleNames[finding.rule]]
      .some(text => text?.toLowerCase().includes(term)))) ?? [];
});
const page = computed(() => matches.value.slice(offset.value, offset.value + limit));
function review(row: Finding) {
  if (!props.busy && site.value?.id === row.site_id && page.value.includes(row)) emit("review", row);
}
function proposeException(row: Finding) {
  if (!props.exceptionControls || props.busy || site.value?.id !== row.site_id || !page.value.includes(row)) return;
  emit("exception", { site_id: row.site_id, path: row.path, rule: row.rule, sha256: row.sha256 });
}
</script>

<template>
  <section class="php-scan" aria-label="PHP 风险扫描结果">
    <el-alert v-if="!scan" type="warning" :closable="false"
      title="扫描范围或文件身份无法核对，请重新扫描。" />
    <template v-else>
      <header class="php-scan-heading">
        <div><h3>PHP 风险扫描结果</h3><p>{{ site?.domain || scan.site_id }} · {{ scan.checked_at }}</p></div>
        <p>已扫描 {{ scan.scanned_php }} 个 PHP 文件 · {{ scan.findings_count }} 条待审查命中<span v-if="scan.reviewed_hits"> · {{ scan.reviewed_hits }} 条命中已列为例外</span></p>
      </header>
      <el-alert v-if="scan.partial" type="warning" :closable="false"
        title="扫描或明细达到上限。可缩小范围后重新扫描。" />
      <p>确认误报后可为当前文件摘要添加扫描例外。</p>
      <div class="php-scan-tools">
        <el-input v-model="search" aria-label="筛选当前扫描结果" placeholder="按路径或规则筛选当前结果" maxlength="128" clearable />
        <el-radio-group v-model="severity" aria-label="筛选风险级别">
          <el-radio-button value="">全部 {{ scan.findings_count }}</el-radio-button>
          <el-radio-button value="high">高风险 {{ highCount }}</el-radio-button>
          <el-radio-button value="warning">需核对 {{ scan.findings_count - highCount }}</el-radio-button>
        </el-radio-group>
      </div>
      <el-table :data="page" :empty-text="scan.findings_count ? '当前筛选无匹配项' : '本次扫描无规则命中'">
        <el-table-column label="网站内文件" min-width="200">
          <template #default="{ row }">{{ row.path }}<span class="php-scan-line">第 {{ row.line }} 行</span></template>
        </el-table-column>
        <el-table-column label="规则与证据" min-width="220">
          <template #default="{ row }">
            <el-tag size="small" :type="row.severity === 'high' ? 'danger' : 'warning'">{{ row.severity === 'high' ? '高风险' : '需核对' }}</el-tag>
            {{ ruleNames[row.rule] || row.rule }}
            <pre class="php-scan-evidence">{{ row.evidence }}</pre>
          </template>
        </el-table-column>
        <el-table-column v-if="site" label="操作" :width="exceptionControls ? 188 : 106">
          <template #default="{ row }">
            <el-button type="primary" link :disabled="busy" @click="review(row)">审查隔离</el-button>
            <el-button v-if="exceptionControls" type="primary" link :disabled="busy" @click="proposeException(row)">设为例外</el-button>
          </template>
        </el-table-column>
      </el-table>
      <nav v-if="matches.length > limit" aria-label="扫描结果分页">
        <el-button :disabled="offset === 0" @click="offset -= limit">上一页</el-button>
        <span role="status">第 {{ offset + 1 }}–{{ offset + page.length }} 条，共 {{ matches.length }} 条</span>
        <el-button :disabled="offset + limit >= matches.length" @click="offset += limit">下一页</el-button>
      </nav>
    </template>
  </section>
</template>

<style scoped>
.php-scan { display: grid; gap: 12px; }
.php-scan-heading { display: flex; justify-content: space-between; align-items: center; gap: 8px 16px; flex-wrap: wrap; }
.php-scan h3, .php-scan p { margin: 0; }
.php-scan-heading p, .php-scan-line { color: var(--el-text-color-secondary); font-size: 13px; overflow-wrap: anywhere; }
.php-scan-line { display: block; }
.php-scan-tools { display: flex; flex-wrap: wrap; gap: 10px; font-variant-numeric: tabular-nums; }
.php-scan-evidence { margin: 4px 0 0; white-space: pre-wrap; overflow-wrap: anywhere; }
.php-scan nav { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.php-scan-tools .el-input { flex: 1 1 240px; }
</style>
