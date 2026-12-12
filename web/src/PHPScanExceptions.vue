<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";
import { formatPanelDateTime } from "./panelTime";
import type { PHPScanFindingIdentity } from "./phpSecurity";

type Entry = Omit<PHPScanFindingIdentity, "site_id"> & { reviewed_at: string };
type Policy = { site_id: string; revision: number; entries: Entry[] };

const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  sites: { id: string; name: string; domain: string }[];
  initial?: PHPScanFindingIdentity;
}>();
const emit = defineEmits<{ clearInitial: [] }>();
const selectedSite = ref("");
const candidate = ref<PHPScanFindingIdentity>();
const policy = ref<Policy>();
const busy = ref(false);
const error = ref("");
const notice = ref("");
let generation = 0;

const sameFinding = (a: Omit<Entry, "reviewed_at">, b: Omit<Entry, "reviewed_at">) =>
  a.path === b.path && a.rule === b.rule && a.sha256 === b.sha256;
const existing = computed(() => {
  const current = candidate.value;
  return !!current && !!policy.value?.entries.some(row => sameFinding(row, current));
});

function verify(value: Policy, site: string) {
  if (value.site_id !== site || !Number.isSafeInteger(value.revision) || value.revision < 0 ||
      !Array.isArray(value.entries) || value.entries.length > 128 || value.entries.some(row =>
        !row || typeof row.path !== "string" || !row.path || row.path.length > 4096 ||
        !/^[a-z0-9-]{1,64}$/.test(row.rule) || !/^[a-f0-9]{64}$/.test(row.sha256) ||
        !Number.isFinite(Date.parse(row.reviewed_at)))) {
    throw new Error("扫描例外与所选网站不一致");
  }
}

async function read(site: string) {
  const request = ++generation;
  policy.value = undefined;
  busy.value = false;
  error.value = notice.value = "";
  if (!props.sites.some(row => row.id === site)) return;
  busy.value = true;
  try {
    const out = await props.api<Policy>("/app-modules/php-code-security/scan-exceptions", "POST", { site_id: site });
    if (generation !== request) return;
    verify(out, site);
    policy.value = out;
  } catch (cause) {
    if (generation === request) error.value = cause instanceof Error ? cause.message : "读取扫描例外失败";
  } finally {
    if (generation === request) busy.value = false;
  }
}

function chooseSite(site: string) {
  selectedSite.value = site;
  candidate.value = undefined;
  emit("clearInitial");
  void read(site);
}

watch(() => props.initial, value => {
  if (!value || !props.sites.some(site => site.id === value.site_id)) return;
  selectedSite.value = value.site_id;
  candidate.value = { ...value };
  void read(value.site_id);
}, { immediate: true });

async function change(row: Pick<Entry, "path" | "rule" | "sha256">, add: boolean) {
  const current = policy.value;
  const request = generation;
  if (!current || current.site_id !== selectedSite.value || busy.value) return;
  busy.value = true;
  error.value = notice.value = "";
  try {
    await ElMessageBox.confirm(
      add ? "允许此站点当前文件摘要对应的这一条规则例外。文件内容变化后将重新报告。"
        : "下一次扫描会重新报告这条规则的命中。",
      add ? "确认添加扫描例外" : "确认撤销扫描例外",
      { confirmButtonText: add ? "添加例外" : "撤销例外", cancelButtonText: "取消", type: "warning" },
    );
    if (generation !== request || current !== policy.value || current.site_id !== selectedSite.value) return;
    const action = add ? "save-scan-exception" : "remove-scan-exception";
    const out = await props.api<Policy>("/app-modules/php-code-security/" + action, "POST", {
      site_id: current.site_id, expected_revision: current.revision, path: row.path, php_scan_rule: row.rule, expected_sha: row.sha256,
    });
    if (generation !== request) return;
    verify(out, current.site_id);
    if (out.entries.some(entry => sameFinding(entry, row)) !== add || out.revision !== current.revision + 1) {
      throw new Error("扫描例外保存回执不一致，请重新读取");
    }
    policy.value = out;
    if (add) {
      candidate.value = undefined;
      emit("clearInitial");
    }
    notice.value = add ? "已添加扫描例外。重新扫描后可核对生效范围。" : "已撤销扫描例外。";
  } catch (cause) {
    if (generation === request && cause instanceof Error) {
      policy.value = undefined;
      error.value = cause.message;
    }
  } finally {
    if (generation === request) busy.value = false;
  }
}
onBeforeUnmount(() => { generation++; });
</script>

<template>
  <section aria-label="PHP 静态扫描例外" class="php-exceptions" v-loading="busy">
    <div class="php-exception-tools">
      <el-select :model-value="selectedSite" filterable placeholder="选择网站" aria-label="扫描例外网站"
        :disabled="busy" @update:model-value="chooseSite">
        <el-option v-for="site in sites" :key="site.id" :value="site.id" :label="site.name + ' · ' + site.domain" />
      </el-select>
      <el-button :disabled="!selectedSite || busy" @click="read(selectedSite)">刷新例外清单</el-button>
    </div>
    <p>扫描例外按本站文件路径、当前 SHA-256 和规则生效。文件变化后将重新报告。</p>
    <el-alert v-if="error" type="error" :title="error" :closable="false" />
    <p v-if="notice" role="status">{{ notice }}</p>
    <section v-if="candidate" aria-label="待添加例外" class="php-exception-draft">
      <el-descriptions :column="1" border>
        <el-descriptions-item label="文件">{{ candidate.path }}</el-descriptions-item>
        <el-descriptions-item label="规则">{{ candidate.rule }}</el-descriptions-item>
        <el-descriptions-item label="SHA-256"><code>{{ candidate.sha256 }}</code></el-descriptions-item>
      </el-descriptions>
      <el-button type="primary" :disabled="!policy || busy || existing" @click="change(candidate, true)">确认例外</el-button>
      <el-button @click="candidate = undefined; emit('clearInitial')">取消选择</el-button>
      <p v-if="existing">此文件摘要的这条规则已有扫描例外。</p>
    </section>
    <el-table v-if="policy" :data="policy.entries" empty-text="该站点暂无扫描例外">
      <el-table-column prop="path" label="文件" min-width="180" />
      <el-table-column prop="rule" label="规则" min-width="140" />
      <el-table-column prop="sha256" label="SHA-256" min-width="150" show-overflow-tooltip />
      <el-table-column label="确认时间" min-width="155">
        <template #default="{ row }">{{ formatPanelDateTime(row.reviewed_at) }}</template>
      </el-table-column>
      <el-table-column label="操作" width="110">
        <template #default="{ row }"><el-button link type="primary" :disabled="busy" @click="change(row, false)">撤销例外</el-button></template>
      </el-table-column>
    </el-table>
  </section>
</template>

<style scoped>
.php-exceptions { display: grid; gap: 12px; }
.php-exception-tools { display: flex; gap: 10px; flex-wrap: wrap; }
.php-exception-tools .el-select { width: min(100%, 340px); }
.php-exception-draft { display: grid; gap: 9px; justify-items: start; }
.php-exception-draft code { overflow-wrap: anywhere; }
</style>
