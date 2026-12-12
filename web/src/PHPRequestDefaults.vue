<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";

const groups = {
  "memory-limit": [{ key: "memory_mb", label: "单次脚本内存上限（MiB）", min: 32, max: 2048 }],
  "upload-limits": [
    { key: "upload_mb", label: "单文件上限（MiB）", min: 1, max: 512 },
    { key: "post_mb", label: "POST 上限（MiB）", min: 1, max: 512 },
    { key: "max_file_uploads", label: "单次上传文件数", min: 1, max: 1024 },
  ],
  "execution-limit": [
    { key: "max_execution_seconds", label: "脚本执行（秒）", min: 0, max: 3600, help: "0 表示不限。" },
    { key: "max_input_time_seconds", label: "输入解析（秒）", min: -1, max: 3600, help: "-1 沿用脚本执行上限，0 表示不限。" },
    { key: "max_input_variables", label: "每类输入变量上限", min: 1, max: 100000 },
  ],
} as const;
type Field = (typeof groups)[keyof typeof groups][number];
type Mode = keyof typeof groups | "disabled-functions";
type Limits = Partial<Record<Field["key"], number>> & { disabled_functions?: string[] };
interface Defaults {
  release_id: string;
  revision: string;
  limits: Limits;
}
const allFields = [...groups["memory-limit"], ...groups["upload-limits"], ...groups["execution-limit"]];
const props = defineProps<{
  release: string;
  mode: Mode;
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
}>();
const fields = computed(() => props.mode === "disabled-functions" ? [] : groups[props.mode]);
const heading: Record<Mode, string> = {
  "memory-limit": "版本默认内存限制",
  "upload-limits": "版本默认上传限制",
  "execution-limit": "版本默认超时与输入限制",
  "disabled-functions": "版本禁用函数",
};
const disabledFunctionsText = ref("");
const phpFunctionName = /^[a-z_][a-z0-9_]{0,79}$/;
const reservedFunctions = new Set(["array_map", "explode", "filter_var", "function_exists", "header", "in_array", "ini_get", "phpversion", "trim"]);
const functionsText = (limits: Limits) => (limits.disabled_functions ?? []).join(",");
function validFunctions(functions?: string[]) {
  return functions === undefined || Array.isArray(functions) && functions.length <= 64 &&
    new Set(functions).size === functions.length &&
    functions.every(value => typeof value === "string" && phpFunctionName.test(value) && !reservedFunctions.has(value));
}
const saved = ref<Defaults>();
const draft = reactive<Limits>({});
const loading = ref(false);
const saving = ref(false);
const error = ref("");
const notice = ref("");
let generation = 0;

function validLimits(limits: Limits) {
  return allFields.every(({ key, min, max }) => {
    const value = limits[key];
    return value === undefined || Number.isInteger(value) && value >= min && value <= max;
  }) && (limits.post_mb === undefined || limits.memory_mb === undefined || limits.post_mb <= limits.memory_mb) &&
    (limits.upload_mb === undefined) === (limits.post_mb === undefined) &&
    (limits.upload_mb === undefined || limits.upload_mb <= (limits.post_mb ?? 0)) &&
    validFunctions(limits.disabled_functions);
}
const canSave = computed(() => saved.value && validLimits(draft) &&
  (props.mode === "disabled-functions"
    ? functionsText(draft) !== functionsText(saved.value.limits)
    : fields.value.some(({ key }) => draft[key] !== saved.value?.limits[key])));

function accept(result: Defaults, release: string) {
  if (result.release_id !== release || !/^[a-f0-9]{64}$/.test(result.revision) ||
      !result.limits || !validLimits(result.limits)) {
    throw new Error("版本请求限制回执无法核对");
  }
  saved.value = result;
  for (const { key } of allFields) draft[key] = result.limits[key];
  draft.disabled_functions = result.limits.disabled_functions;
  disabledFunctionsText.value = functionsText(result.limits);
}
function update(key: Field["key"], value: number | undefined | null) {
  draft[key] = typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function updateFunctions(value: string) {
  disabledFunctionsText.value = value;
  const functions = value.toLowerCase().split(/[\s,，]+/).filter(Boolean);
  draft.disabled_functions = functions.length ? functions : undefined;
}

async function refresh() {
  const ticket = ++generation;
  const { release } = props;
  saved.value = undefined;
  loading.value = true;
  saving.value = false;
  error.value = notice.value = "";
  try {
    const result = await props.api<Defaults>(`/php/runtime/${release}/request-defaults`);
    if (ticket === generation) accept(result, release);
  } catch (cause) {
    if (ticket === generation) error.value = cause instanceof Error ? cause.message : "读取版本请求限制失败";
  } finally {
    if (ticket === generation) loading.value = false;
  }
}

async function save() {
  const ticket = generation;
  const { release } = props;
  const previous = saved.value;
  if (!canSave.value || !previous || saving.value || loading.value) return;
  const limits = { ...draft };
  saving.value = true;
  error.value = notice.value = "";
  try {
    await ElMessageBox.confirm(
      "此版本的 PHP-FPM 池会在下次启动时采用新默认值。站点已设置的参数优先。",
      "保存 PHP 版本默认值",
      { type: "warning", confirmButtonText: "保存设置", cancelButtonText: "取消" },
    );
    if (ticket !== generation || saved.value !== previous || props.release !== release) return;
    const result = await props.api<Defaults>(`/php/runtime/${release}/request-defaults`, "PUT", {
      expected_revision: previous.revision,
      limits,
    });
    if (ticket !== generation) return;
    accept(result, release);
    notice.value = "已保存。要立即加载，可在「负载状态」中重启相应站点的 PHP-FPM 池。";
  } catch (cause) {
    if (ticket === generation && cause instanceof Error) error.value = cause.message;
  } finally {
    if (ticket === generation) saving.value = false;
  }
}

watch(() => props.release, refresh, { immediate: true });
onBeforeUnmount(() => { generation++; });
</script>

<template>
  <section v-loading="loading" class="php-request-defaults" aria-label="版本默认请求限制">
    <header>
      <h4>{{ heading[mode] }}</h4>
      <el-button :disabled="saving || loading" @click="refresh">刷新设置</el-button>
    </header>
    <el-alert v-if="error" type="error" :title="error" :closable="false" />
    <el-alert v-if="notice" type="success" :title="notice" :closable="false" />
    <el-form v-if="saved" label-position="top" :disabled="saving">
      <div v-if="mode==='upload-limits'" class="svc-tools"><span>单文件与 POST 上限</span>
        <el-button v-for="v in [16,32,64,128,256,512]" :key="v" :disabled="draft.memory_mb!==undefined&&v>draft.memory_mb" @click="update('upload_mb',v);update('post_mb',v)">{{v}} MiB</el-button>
      </div>
      <div v-if="mode==='execution-limit'" class="svc-tools"><span>脚本执行上限</span>
        <el-button v-for="v in [30,60,120,300,600]" :key="v" @click="update('max_execution_seconds',v)">{{v}} 秒</el-button>
      </div>
      <template v-if="mode === 'disabled-functions'">
        <el-form-item label="函数名" :error="validFunctions(draft.disabled_functions) ? '' : '请填写至多 64 个不重复且非面板运行检查所需的函数名。'">
          <el-input :model-value="disabledFunctionsText" type="textarea" :rows="3" maxlength="5200" aria-label="版本禁用函数名"
            placeholder="用逗号或换行分隔函数名" @update:model-value="updateFunctions" />
        </el-form-item>
        <p>保存后，各站点的 PHP-FPM 池下次启动时会叠加这些限制。清空可撤销本版本新增的限制。</p>
      </template>
      <div v-else class="php-request-fields">
        <el-form-item v-for="field in fields" :key="field.key" :label="field.label">
          <el-input-number :model-value="draft[field.key]" :aria-label="field.label" :min="field.min" :max="field.max"
            :precision="0" placeholder="沿用基础配置" @update:model-value="(value: number | undefined | null) => update(field.key, value)" />
          <small v-if="'help' in field">{{ field.help }}</small>
        </el-form-item>
      </div>
      <p v-if="mode === 'memory-limit'">清空后沿用该版本 php.ini 的内存上限。</p>
      <el-alert v-if="draft.post_mb !== undefined && draft.memory_mb !== undefined && draft.post_mb > draft.memory_mb"
        title="版本默认内存上限须大于或等于 POST 上限。" type="warning" :closable="false" />
      <p v-if="mode === 'upload-limits'">单文件和 POST 上限同时设置或清空。上传还受 Nginx 请求体上限约束，可在下面的站点参数中联动设置。</p>
      <div v-if="mode!=='disabled-functions' && canSave" class="svc-diff">
       <div v-for="f in fields.filter(f=>draft[f.key]!==saved?.limits[f.key])" :key="f.key">{{f.label}}　{{saved.limits[f.key]??'默认'}} → {{draft[f.key]??'默认'}}</div>
      </div>
      <el-button type="primary" :disabled="!canSave"  :loading="saving" @click="save">保存版本默认值</el-button>
      <el-button :disabled="saving" @click="accept(saved,release)">撤销本次编辑</el-button>
    </el-form>
  </section>
</template>

<style scoped>
.php-request-defaults { margin-bottom: 16px; padding: 14px 16px; border: 1px solid var(--el-border-color-lighter); border-radius: 8px; }
.php-request-defaults header { display: flex; gap: 8px; flex-wrap: wrap; justify-content: space-between; align-items: center; margin: 0 0 12px; }
.php-request-defaults h4 { margin: 0; }
.php-request-defaults .el-alert { margin-bottom: 10px; }
.php-request-fields { display: grid; gap: 0 16px; grid-template-columns: repeat(auto-fit, minmax(min(100%, 200px), 1fr)); }
.php-request-fields small { display: block; width: 100%; line-height: 1.5; }
.php-request-defaults p, .php-request-fields small { color: var(--el-text-color-secondary); }
</style>
