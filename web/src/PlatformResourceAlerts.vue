<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue';

type API = <T>(path: string, method?: string, body?: unknown) => Promise<T>;
type Metric = 'cpu' | 'memory' | 'disk' | 'swap' | 'load_1' | 'load_5' | 'load_15';
type Host = { id: string; sha: string };
type RuleInput = {
  id: string; host: string; host_sha: string; metric: Metric;
  threshold: number; hold_seconds: number; enabled: boolean; revision: number;
};
type Rule = RuleInput & { value: number | null; sampled_at: number; bound: boolean };
type Alert = {
  id: string; host: string; metric: Metric; threshold: number; peak: number;
  state: 'active' | 'resolved' | 'retired'; opened_at: number; closed_at: number;
};
type Page = { installation_id: string; hosts: Host[]; rules: Rule[]; history: Alert[]; history_has_more: boolean };

const props = defineProps<{ api: API; active: boolean; installationId: string; loadSupported: boolean; swapSupported: boolean }>();
const base = '/app-modules/platform-ops/resource-alerts';
const percentageMetrics = { cpu: 'CPU', memory: '内存', disk: '磁盘' };
const loadMetrics = { load_1: '1 分钟负载', load_5: '5 分钟负载', load_15: '15 分钟负载' };
const swapMetrics = { swap: 'Swap 使用率' };
const metrics: Record<Metric, string> = { ...percentageMetrics, ...swapMetrics, ...loadMetrics };
const options = computed(() => ({
  ...percentageMetrics,
  ...(props.swapSupported ? swapMetrics : {}),
  ...(props.loadSupported ? loadMetrics : {}),
}));
const isLoad = (metric: Metric) => Object.hasOwn(loadMetrics, metric);
const formatValue = (metric: Metric, value: number) => isLoad(metric) ? value.toFixed(2) : value.toFixed(1) + '%';
const states: Record<Alert['state'], string> = { active: '告警中', resolved: '已恢复', retired: '规则或主机登记已变更' };
const page = ref<Page>();
const busy = ref(false);
const error = ref('');
const notice = ref('');
const historyOffset = ref(0);
const emptyHistoryFilters = () => ({ host: '', metric: '' as Metric | '', state: '' as Alert['state'] | '' });
const historyFilters = ref(emptyHistoryFilters());
const appliedHistoryFilters = ref(emptyHistoryFilters());
const emptyRule = (): RuleInput => ({
  id: '', host: '', host_sha: '', metric: 'cpu', threshold: 90, hold_seconds: 60, enabled: true, revision: 0,
});
const form = ref<RuleInput>(emptyRule());
let epoch = 0;
let timer: ReturnType<typeof setInterval> | undefined;
const host = computed(() => page.value?.hosts.find(item => item.id === form.value.host));
const existing = computed(() => !form.value.id && page.value?.rules.some(row => row.host === form.value.host && row.metric === form.value.metric));
const loadRule = computed(() => isLoad(form.value.metric));
const minimumThreshold = computed(() => loadRule.value ? .01 : 1);
const maximumThreshold = computed(() => loadRule.value ? 1000000 : 100);
const canSave = computed(() => !!host.value && !existing.value && (!loadRule.value || props.loadSupported) &&
  (form.value.metric !== 'swap' || props.swapSupported) &&
  Number.isFinite(form.value.threshold) && form.value.threshold >= minimumThreshold.value && form.value.threshold <= maximumThreshold.value &&
  Number.isInteger(form.value.hold_seconds) && form.value.hold_seconds >= 30 && form.value.hold_seconds <= 3600);

function resetForm() {
  form.value = { ...emptyRule(), host: page.value?.hosts[0]?.id ?? '' };
}

async function refresh() {
  if (!props.active || busy.value) return;
  const active = epoch;
  busy.value = true;
  error.value = '';
  try {
    const { host, metric, state } = appliedHistoryFilters.value;
    const query = new URLSearchParams({ history_offset: String(historyOffset.value) });
    if (host) query.set('history_host', host);
    if (metric) query.set('history_metric', metric);
    if (state) query.set('history_state', state);
    const result = await props.api<Page>(base + '?' + query);
    if (active !== epoch) return;
    if (result.installation_id !== props.installationId) throw Error('安装实例已变化，请重新打开应用设置');
    page.value = result;
    if (!form.value.host) resetForm();
  } catch (err) {
    if (active === epoch) {
      page.value = undefined;
      error.value = (err as Error).message;
    }
  } finally {
    if (active === epoch) busy.value = false;
  }
}

function edit(row: Rule) {
  form.value = {
    id: row.id, host: row.host, host_sha: row.host_sha, metric: row.metric,
    threshold: row.threshold, hold_seconds: row.hold_seconds, enabled: row.enabled, revision: row.revision,
  };
}

async function apply(remove?: Rule) {
  if (busy.value || !props.active || !page.value || (!remove && !canSave.value)) return;
  const active = epoch;
  const source = remove || form.value;
  const body: RuleInput & { installation_id: string } = {
    id: source.id, host: source.host, metric: source.metric,
    threshold: source.threshold, hold_seconds: source.hold_seconds, enabled: source.enabled,
    revision: source.revision, host_sha: remove?.host_sha ?? host.value!.sha, installation_id: page.value.installation_id,
  };
  error.value = '';
  notice.value = '';
  busy.value = true;
  try {
    const result = await props.api<{ saved: boolean }>(base, remove ? 'DELETE' : 'POST', body);
    if (active !== epoch) return;
    if (result.saved !== true) throw Error('未取得规则保存回执');
    notice.value = remove ? '规则已删除，历史告警保留' : '规则已保存';
    resetForm();
  } catch (err) {
    if (active === epoch) {
      error.value = (err as Error).message;
      page.value = undefined;
    }
    return;
  } finally {
    if (active === epoch) busy.value = false;
  }
  if (active === epoch) await refresh();
}

function filterHistory(clear = false) {
  if (busy.value) return;
  if (clear) historyFilters.value = emptyHistoryFilters();
  appliedHistoryFilters.value = { ...historyFilters.value };
  historyOffset.value = 0;
  void refresh();
}

function historyPage(delta: number) {
  if (busy.value) return;
  historyOffset.value = Math.max(0, historyOffset.value + delta);
  void refresh();
}

function resetWorkspace() {
  epoch++;
  historyOffset.value = 0;
  historyFilters.value = emptyHistoryFilters();
  appliedHistoryFilters.value = emptyHistoryFilters();
  clearInterval(timer);
  page.value = undefined;
  error.value = '';
  notice.value = '';
  busy.value = false;
  resetForm();
}
watch(loadRule, value => {
  if (!form.value.id) form.value.threshold = value ? 1 : 90;
}, { flush: 'sync' });
watch(() => [props.active, props.installationId, props.loadSupported, props.swapSupported], () => {
  resetWorkspace();
  if (props.active) {
    void refresh();
    timer = setInterval(() => void refresh(), 30_000);
  }
}, { immediate: true, flush: 'sync' });
onBeforeUnmount(resetWorkspace);

const timeLabel = (value: number) => value > 0 ? new Date(value * 1000).toLocaleString() : '—';
function ruleState(row: Rule) {
  if (!row.bound) return '主机登记已变化';
  if (!row.enabled) return '已停用';
  return row.value === null ? '等待有效样本' : '采样中';
}
</script>

<template>
  <section class="resource-alerts">
    <div class="resource-toolbar">
      <h3>主机指标告警</h3>
      <el-button :loading="busy" @click="refresh">刷新</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <p v-if="notice" role="status">{{ notice }}</p>
    <template v-if="page">
      <p>每 30 秒读取登记主机指标。指标持续达到阈值后触发告警。恢复线为阈值减 5 个百分点，最低为 0%。</p>
      <p v-if="loadSupported">平均负载以 Linux 负载值计，恢复线为阈值的 90%。</p>
      <p v-if="form.metric === 'swap'">主机未配置 Swap 或缺少可用的 Swap 样本时，此规则等待采样。</p>
      <p v-if="!page.hosts.length">请先登记主机，再添加告警规则。</p>
      <form v-else class="resource-form" @submit.prevent="apply()">
        <label>主机
          <select v-model="form.host" :disabled="!!form.id || busy">
            <option v-for="item in page.hosts" :key="item.id" :value="item.id">{{ item.id }}</option>
          </select>
        </label>
        <label>指标
          <select v-model="form.metric" :disabled="!!form.id || busy">
            <option v-for="(label, key) in options" :key="key" :value="key">{{ label }}</option>
          </select>
        </label>
        <label>{{ loadRule ? "负载阈值" : "阈值（%）" }}<input v-model.number="form.threshold" type="number" :min="minimumThreshold" :max="maximumThreshold" :step="loadRule ? 0.01 : 0.1" required :disabled="busy" /></label>
        <label>持续时间（秒）<input v-model.number="form.hold_seconds" type="number" min="30" max="3600" required :disabled="busy" /></label>
        <label class="resource-checkbox"><input v-model="form.enabled" type="checkbox" :disabled="busy" />启用后台采样</label>
        <div class="resource-actions">
          <el-button native-type="submit" type="primary" :disabled="busy || !canSave">保存规则</el-button>
          <el-button v-if="form.id" :disabled="busy" @click="resetForm">取消编辑</el-button>
        </div>
        <p v-if="form.id && host && form.host_sha !== host.sha" role="status">保存会将规则绑定到当前登记的主机。</p>
        <p v-if="existing" role="status">该指标已有规则，可在下方点击编辑。</p>
      </form>
      <el-table :data="page.rules" empty-text="暂无告警规则">
        <el-table-column prop="host" label="主机" min-width="125" />
        <el-table-column label="指标" width="80"><template #default="{ row }">{{ metrics[row.metric as Metric] }}</template></el-table-column>
        <el-table-column label="阈值 / 持续时间" min-width="132"><template #default="{ row }">{{ formatValue(row.metric, row.threshold) }} / {{ row.hold_seconds }} 秒</template></el-table-column>
        <el-table-column label="最新值" width="100"><template #default="{ row }">{{ row.value === null ? '待采样' : formatValue(row.metric, row.value) }}</template></el-table-column>
        <el-table-column label="规则状态" min-width="132"><template #default="{ row }">{{ ruleState(row) }}</template></el-table-column>
        <el-table-column label="操作" width="126"><template #default="{ row }">
          <el-button link :disabled="busy || !page?.hosts.some(item => item.id === row.host)" @click="edit(row)">编辑</el-button>
          <el-button link type="danger" :disabled="busy" @click="apply(row)">删除</el-button>
        </template></el-table-column>
      </el-table>
      <div class="resource-toolbar">
        <h4>告警记录</h4>
        <div v-if="historyOffset || page.history_has_more">
          <el-button :disabled="busy || historyOffset === 0" @click="historyPage(-100)">上一页</el-button>
          <el-button :disabled="busy || !page.history_has_more" @click="historyPage(100)">下一页</el-button>
        </div>
      </div>
      <form class="resource-form history-filters" @submit.prevent="filterHistory()">
        <label>主机标识
          <input v-model.trim="historyFilters.host" maxlength="32" pattern="[a-z][a-z0-9\-]{2,31}" :disabled="busy" />
        </label>
        <label>告警指标
          <select v-model="historyFilters.metric" :disabled="busy">
            <option value="">所有指标</option>
            <option v-for="(label, key) in options" :key="key" :value="key">{{ label }}</option>
          </select>
        </label>
        <label>告警状态
          <select v-model="historyFilters.state" :disabled="busy">
            <option value="">所有状态</option>
            <option v-for="(label, key) in states" :key="key" :value="key">{{ label }}</option>
          </select>
        </label>
        <div class="resource-actions">
          <el-button native-type="submit" :disabled="busy">筛选记录</el-button>
          <el-button native-type="button" :disabled="busy" @click="filterHistory(true)">重置筛选</el-button>
        </div>
      </form>
      <el-table :data="page.history" empty-text="暂无符合条件的告警记录">
        <el-table-column prop="host" label="主机" min-width="125" />
        <el-table-column label="指标" width="80"><template #default="{ row }">{{ metrics[row.metric as Metric] }}</template></el-table-column>
        <el-table-column label="阈值 / 峰值" min-width="112"><template #default="{ row }">{{ formatValue(row.metric, row.threshold) }} / {{ formatValue(row.metric, row.peak) }}</template></el-table-column>
        <el-table-column label="状态" min-width="145"><template #default="{ row }">{{ states[row.state as Alert['state']] }}</template></el-table-column>
        <el-table-column label="触发起点" min-width="165"><template #default="{ row }">{{ timeLabel(row.opened_at) }}</template></el-table-column>
        <el-table-column label="结束时间" min-width="165"><template #default="{ row }">{{ timeLabel(row.closed_at) }}</template></el-table-column>
      </el-table>
    </template>
  </section>
</template>

<style scoped>
.resource-alerts { padding: 2px 0 12px; min-width: 0; }
.resource-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.resource-toolbar h3, .resource-alerts h4 { margin: 12px 0; }
.resource-alerts p { color: var(--el-text-color-regular); font-size: 13px; line-height: 1.6; }
.resource-form { display: grid; grid-template-columns: repeat(auto-fit, minmax(132px, 1fr)); gap: 12px; padding: 14px; border: 1px solid var(--el-border-color); border-radius: 8px; margin: 14px 0; }
.history-filters { margin-top: 0; }
.resource-form label { display: grid; gap: 6px; min-width: 0; font-size: 13px; }
.resource-form select, .resource-form input:not([type="checkbox"]) { min-height: 36px; width: 100%; box-sizing: border-box; border-radius: 5px; border: 1px solid var(--el-border-color); background: var(--el-bg-color); color: var(--el-text-color-primary); padding: 0 8px; }
.resource-form .resource-checkbox { display: flex; align-items: center; }
.resource-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.resource-actions .el-button { margin: 0; }
.resource-form p { grid-column: 1 / -1; margin: 0; }
</style>
