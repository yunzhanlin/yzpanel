<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";

interface Tuning {
  server_id: string;
  release_id: string;
  revision: string;
  values: Record<string, number>;
  persisted: Record<string, number>;
  slow_log_file_verified: boolean;
}
const fields = [
  { key: "max_connections", label: "最大连接数", unit: "个", scale: 1, min: 1, max: 100000, step: 1, precision: 0 },
  { key: "wait_timeout", label: "空闲连接超时", unit: "秒", scale: 1, min: 1, max: 31536000, step: 1, precision: 0 },
  { key: "interactive_timeout", label: "交互连接超时", unit: "秒", scale: 1, min: 1, max: 31536000, step: 1, precision: 0 },
  { key: "connect_timeout", label: "连接握手超时", unit: "秒", scale: 1, min: 2, max: 31536000, step: 1, precision: 0 },
  { key: "net_read_timeout", label: "网络读取超时", unit: "秒", scale: 1, min: 1, max: 31536000, step: 1, precision: 0 },
  { key: "net_write_timeout", label: "网络写入超时", unit: "秒", scale: 1, min: 1, max: 31536000, step: 1, precision: 0 },
  { key: "thread_cache_size", label: "线程缓存", unit: "个", scale: 1, min: 0, max: 16384, step: 1, precision: 0 },
  { key: "table_open_cache", label: "打开表缓存", unit: "个", scale: 1, min: 1, max: 524288, step: 1, precision: 0 },
  { key: "sort_buffer_size", label: "排序缓冲区", unit: "KiB", scale: 1024, min: 32, max: 16384, step: 1, precision: 0 },
  { key: "read_buffer_size", label: "顺序读取缓冲区", unit: "KiB", scale: 1024, min: 8, max: 16384, step: 1, precision: 0 },
  { key: "read_rnd_buffer_size", label: "随机读取缓冲区", unit: "KiB", scale: 1024, min: 1, max: 16384, step: 1, precision: 0 },
  { key: "join_buffer_size", label: "关联查询缓冲区", unit: "KiB", scale: 1024, min: 1, max: 16384, step: 1, precision: 0 },
  { key: "tmp_table_size", label: "内存临时表上限", unit: "KiB", scale: 1024, min: 1, max: 262144, step: 1, precision: 0 },
  { key: "binlog_cache_size", label: "事务日志缓存", unit: "KiB", scale: 1024, min: 4, max: 16384, step: 4, precision: 0 },
  { key: "long_query_time", label: "慢查询阈值", unit: "秒", scale: 1000000, min: 0, max: 31536000, step: 0.1, precision: 6 },
  { key: "slow_query_log", label: "慢查询日志", unit: "", scale: 1, min: 0, max: 1, step: 1, precision: 0 },
  { key: "require_secure_transport", label: "要求 TCP 使用 TLS", unit: "", scale: 1, min: 0, max: 1, step: 1, precision: 0 },
  { key: "binlog_expire_logs_seconds", label: "二进制日志保留期限", unit: "秒", scale: 1, min: 0, max: 4294967295, step: 86400, precision: 0 },
] as const;
type Field = typeof fields[number];
const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  instance: string;
  release: string;
  active: boolean;
  transportOnly?: boolean;
  transportUsable?: boolean;
}>();
const emit = defineEmits<{ saved: [] }>();
const tuning = ref<Tuning>();
const query=ref("")
const supportedFields = computed(() => fields.filter(field => (field.key === "require_secure_transport") === !!props.transportOnly &&
  Number.isSafeInteger(tuning.value?.values?.[field.key])));
const filter = ref<"all" | "edited" | "restart" | "inherited">("all");
function edited(field: Field) {
  return wireValue(field) !== tuning.value?.values[field.key];
}
function persistence(field: Field) {
  const value = tuning.value?.persisted[field.key];
  return value === undefined ? "inherited" : value === tuning.value?.values[field.key] ? "equal" : "restart";
}
const filters = computed(() => [
  ["all", "全部", supportedFields.value.length],
  ["edited", "已修改", supportedFields.value.filter(edited).length],
  ["restart", "重启差异", supportedFields.value.filter(f => persistence(f) === "restart").length],
  ["inherited", "未持久化", supportedFields.value.filter(f => persistence(f) === "inherited").length],
] as const);
const availableFields = computed(() => supportedFields.value.filter(field =>
  (filter.value === "all" || (filter.value === "edited" ? edited(field) : persistence(field) === filter.value)) &&
  (field.key + field.label).toLowerCase().includes(query.value.trim().toLowerCase())));
function resetField(field: Field) {
  if (!tuning.value || activeSave.value) return;
  draft.value[field.key] = tuning.value.values[field.key] / field.scale;
  preset.value = 0;
}
function clearFilters() {
  query.value = "";
  filter.value = "all";
}
const preset=ref(0)
const bufferKeys=['sort_buffer_size','read_buffer_size','read_rnd_buffer_size','join_buffer_size','binlog_cache_size'] as const
const estimate=computed(()=>{
 const count=draft.value.max_connections
 if(!count||bufferKeys.some(k=>typeof draft.value[k]!=='number'))return
 const per=bufferKeys.reduce((total,k)=>total+(draft.value[k]||0),0)
 return {per,combined:Math.ceil(per*count/1024)}
})
function choosePreset(size:number){
 if(!tuning.value||activeSave.value)return
 clearFilters()
 if(!size){populate(tuning.value);return}
 preset.value=size
 const n=Math.min(8,size)
 const values={max_connections:Math.min(200,20+size*10),thread_cache_size:4*n,table_open_cache:256*n,sort_buffer_size:128*n,read_buffer_size:64*n,read_rnd_buffer_size:128*n,join_buffer_size:128*n,binlog_cache_size:32*n,tmp_table_size:4096*n}
 for(const k of Object.keys(values) as (keyof typeof values)[])if(tuning.value.values[k]!==undefined)draft.value[k]=values[k]
}

const draft = ref<Partial<Record<Field["key"], number>>>({});
const loading = ref(false), activeSave = ref<Field["key"]>();
const error = ref(""), saved = ref("");
let epoch = 0;

function accept(result: Tuning, instance: string, release: string) {
  return result.server_id === instance && result.release_id === release && /^[a-f0-9]{64}$/.test(result.revision) &&
    !!result.persisted && fields.every(field => !["max_connections","long_query_time","slow_query_log"].includes(field.key) && result.values?.[field.key] === undefined ||
      Number.isSafeInteger(result.values?.[field.key]) && result.values[field.key] >= field.min * field.scale &&
      result.values[field.key] <= field.max * field.scale);
}
function populate(result: Tuning) {
  preset.value=0; tuning.value = result;
  draft.value = Object.fromEntries(supportedFields.value.map(field => [field.key, result.values[field.key] / field.scale]));
}
async function refresh() {
  const current = ++epoch;
  const instance = props.instance, release = props.release;
  tuning.value = undefined;
  draft.value = {};
  error.value = "";
  loading.value = props.active;
  if (!props.active) return;
  try {
    const result = await props.api<Tuning>(`/databases/instances/${instance}/tuning`);
    if (current !== epoch) return;
    if (!accept(result, instance, release)) throw new Error("设置回执与当前实例不一致");
    populate(result);
  } catch (cause) {
    if (current === epoch) error.value = (cause as Error).message;
  } finally {
    if (current === epoch) loading.value = false;
  }
}
function wireValue(field: Field) {
  const value = draft.value[field.key];
  if (typeof value !== "number" || !Number.isFinite(value) || value < field.min || value > field.max) return undefined;
  if(field.key==="binlog_cache_size" && value%4!==0)return undefined;
  const scaled = Math.round(value * field.scale);
  return Number.isSafeInteger(scaled) ? scaled : undefined;
}
function canSave(field: Field) {
  const value = wireValue(field);
  const current = tuning.value;
  if (!current || value === undefined || activeSave.value) return false;
  if (field.key === "slow_query_log" && value === 1 && !current.slow_log_file_verified) return false;
  if (field.key === "require_secure_transport" && value === 1 && !props.transportUsable) return false;
  return current.values[field.key] !== value || current.persisted[field.key] !== value;
}
function formatValue(field: Field, value: number | undefined) {
  if (value === undefined) return "由原配置决定";
  if (!Number.isSafeInteger(value) || value < field.min * field.scale || value > field.max * field.scale) return "待核对";
  if (field.key === "slow_query_log" || field.key === "require_secure_transport") return value === 1 ? "开启" : "关闭";
  if (field.key === "binlog_expire_logs_seconds" && value === 0) return "不按时间自动过期";
  return `${value / field.scale} ${field.unit}`;
}
async function save(field: Field, temporary=false) {
  const before = tuning.value, value = wireValue(field);
  if (!canSave(field) || !before || value === undefined) return;
  const instance = props.instance, release = props.release, current = epoch;
  activeSave.value = field.key;
  error.value = saved.value = "";
  try {
    const retentionNote = field.key === "binlog_expire_logs_seconds"
      ? "自动过期启用时，MySQL 可能在重启或日志轮转时清理过期日志。请核对备份与复制所需的保留时间。"
      : "";
    const transportNote = field.key !== "require_secure_transport" ? "" : value === 1
      ? "新建 TCP 连接必须支持 TLS，本机 Unix 套接字仍可使用。"
      : "不强制新建 TCP 连接加密。数据库账户自身的 TLS 要求仍然生效。";
    const confirm = await ElMessageBox.confirm(
      temporary ? `临时将「${field.label}」调整为 ${formatValue(field,value)}？重启后使用原配置，阈值对新连接生效。` : `应用「${field.label}」为 ${formatValue(field, value)}？MySQL 重启后仍会使用该设置。${retentionNote}${transportNote}`,
      temporary ? "临时应用慢日志设置" : "保存 MySQL 设置",
      { confirmButtonText: temporary ? "临时应用" : "应用并保存", cancelButtonText: "取消", type: "warning" },
    ).catch(() => false);
    if (!confirm || current !== epoch || !props.active) return;
    const result = await props.api<Tuning>(`/databases/instances/${instance}/tuning`, "POST", {
      release_id: release, expected_revision: before.revision, setting: field.key, value, ...(temporary ? {runtime_only:true} : {}),
    });
    if (current !== epoch) return;
    if (!accept(result, instance, release) || result.values[field.key] !== value || result.persisted[field.key] !== (temporary ? before.persisted[field.key] : value)) {
      throw new Error("无法核对生效值和保存值，请重新读取");
    }
    const remaining=Object.fromEntries(fields.filter(other=>other.key!==field.key && draft.value[other.key]!==before.values[other.key]/other.scale && result.values[other.key]===before.values[other.key]).map(other=>[other.key,draft.value[other.key]]))
    populate(result)
    Object.assign(draft.value,remaining)
    saved.value = temporary ? `${field.label}已临时应用，重启后使用原配置。` : `${field.label}已应用并保存。`;
    emit("saved");
  } catch (cause) {
    if (current !== epoch) return;
    const failure = (cause as Error).message;
    await refresh();
    if (props.active && props.instance === instance && props.release === release) {
      error.value = error.value ? `${failure}。重新读取失败。` : failure;
    }
  } finally {
    activeSave.value = undefined;
  }
}
watch([() => props.active, () => props.instance, () => props.release], () => {
  saved.value = "";
  clearFilters();
  void refresh();
}, { immediate: true });
onBeforeUnmount(() => { ++epoch; });
</script>

<template>
  <section class="mysql-tuning" v-loading="loading">
    <div class="mysql-tuning-toolbar">
      <el-input v-if="!transportOnly" v-model="query" clearable aria-label="查找 MySQL 参数" placeholder="参数名或说明" style="max-width:220px"/>
      <el-button :disabled="!!activeSave || loading"  @click="saved = ''; refresh()">重新读取设置</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <el-alert v-if="saved" :title="saved" type="success" :closable="false" />
    <template v-if="tuning">
      <div v-if="!transportOnly" class="svc-tools"><span>优化方案</span>
       <el-select :model-value="preset" :disabled="!!activeSave" aria-label="MySQL 优化方案" @change="choosePreset">
        <el-option :value="0" label="自定义 / 还原当前值"/><el-option v-for="n in [1,2,4,8,16,32]" :key="n" :value="n" :label="n+' GiB 实例预算'"/>
       </el-select>
       <span v-if="estimate">五项缓冲区合计 {{estimate.per}} KiB / 连接</span>
       <el-button :disabled="!!activeSave" @click="choosePreset(0)">撤销编辑</el-button>
      </div>
      <p v-if="!transportOnly && estimate" class="svc-tip">按最大连接数且每项分配一次估算约 {{estimate.combined}} MiB。不含临时表、线程栈和 InnoDB。预设仅生成草稿，请逐项确认并核对主机资源。</p>
      <nav v-if="!transportOnly" class="svc-filter" aria-label="MySQL 参数筛选">
        <button v-for="[key,label,count] in filters" :key="key" type="button" :aria-pressed="filter===key"
          @click="filter=key">{{ label }} {{ count }}</button>
      </nav>
      <p v-if="!transportOnly && !availableFields.length">没有匹配的参数 <el-button link type="primary" @click="clearFilters">清除筛选</el-button></p>
      <div v-for="field in availableFields" :key="field.key" class="mysql-tuning-row" :class="{'tune-edited':edited(field)}">
        <div>
          <strong>{{ field.label }}</strong> <code>{{field.key}}</code>
          <small>当前 {{ formatValue(field, tuning.values[field.key]) }} · <span :class="{ 'mysql-diverged': persistence(field)==='restart' }">重启后 {{ formatValue(field, tuning.persisted[field.key]) }}</span></small>
          <small v-if="field.key==='binlog_cache_size'">按 4 KiB 的整数倍设置。</small>
          <small v-if="field.key === 'binlog_expire_logs_seconds'">0 表示关闭按时间自动过期。自动清理状态见二进制日志页。</small>
          <small v-if="field.key === 'slow_query_log' && !tuning.slow_log_file_verified">尚未核对本实例的慢日志文件输出。</small>
        </div>
        <div class="mysql-tuning-edit">
          <el-switch v-if="field.key === 'slow_query_log'" :model-value="draft[field.key] === 1"
            aria-label="慢查询日志" :disabled="!!activeSave || (draft[field.key] !== 1 && !tuning.slow_log_file_verified)"
            @update:model-value="draft[field.key] = $event === true ? 1 : 0" />
          <el-switch v-else-if="field.key === 'require_secure_transport'" :model-value="draft[field.key] === 1"
            aria-label="要求 TCP 使用 TLS" :disabled="!!activeSave || (draft[field.key] !== 1 && !transportUsable)"
            @update:model-value="draft[field.key] = $event === true ? 1 : 0" />
          <el-input-number v-else v-model="draft[field.key]" :aria-label="field.label" :min="field.min"
            @change="preset=0" :max="field.max" :precision="field.precision" :step="field.step" :disabled="!!activeSave" />
          <span v-if="!transportOnly" class="mysql-unit">{{field.unit}}</span>
          <el-button v-if="!transportOnly" link :disabled="!edited(field) || !!activeSave" :aria-label="'还原'+field.label" @click="resetField(field)">还原</el-button>
          <el-button v-if="field.key==='slow_query_log' || field.key==='long_query_time'" :disabled="!edited(field) || !canSave(field)" @click="save(field,true)">临时应用</el-button>
          <el-button type="primary" plain :disabled="!canSave(field)" :loading="activeSave === field.key" @click="save(field)">{{ !transportOnly && !edited(field) && canSave(field) ? '保存当前值' : '应用并保存' }}</el-button>
        </div>
      </div>
      <el-empty v-if="transportOnly && availableFields.length === 0" description="此实例暂未返回可更改的加密要求" :image-size="40" />
      <p v-else-if="transportOnly && !transportUsable" class="mysql-tuning-note">启用前需要核对当前 TLS 协议和有效证书。</p>
      <p v-else-if="!transportOnly" class="mysql-tuning-note">每次应用一项。会话级设置对新连接生效。未持久化的参数在重启后由原配置决定。</p>
    </template>
  </section>
</template>

<style scoped>
.mysql-tuning { min-height: 180px; }
.mysql-tuning-toolbar { display: flex; justify-content: flex-end; margin-bottom: 12px; }
.mysql-tuning-row { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; border-bottom: 1px solid var(--el-border-color-lighter); padding: 14px 0; }
.mysql-tuning-row small { display: block; font-size: 12px; margin-top: 5px; color: var(--el-text-color-secondary); }
.mysql-tuning-edit { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.mysql-tuning-note { color: var(--el-text-color-secondary); font-size: 13px; }
.mysql-diverged { color: var(--el-color-warning-dark-2); }
.mysql-unit { min-width: 2em; font-size: 12px; color: var(--mute); }
.mysql-tuning-row { font-variant-numeric: tabular-nums; }
.mysql-tuning-edit :deep(.el-input-number) { width: 148px; }
@media(min-width: 900px) {
 .mysql-tuning-edit { justify-content: flex-end; }
 .mysql-tuning-row > div:first-child { flex: 1; min-width: 225px; }
}
</style>
