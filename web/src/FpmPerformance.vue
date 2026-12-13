<script setup lang="ts">
import { computed, h, onBeforeUnmount, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";
import {
  saveWebsiteConfiguration,
  type WebsitePreviewReceipt,
} from "./websiteSave";
import { fpmPlan, fpmError } from "./runtimeParameters";
type Pool = {
  max_children: number;
  max_requests: number;
  memory_mb: number;
  fpm_status?: boolean;
  slow_log_seconds?: number;
  process_manager?: "dynamic" | "ondemand";
  dynamic_spare?: {
    start_servers: number;
    min_spare_servers: number;
    max_spare_servers: number;
  };
};
type Site = {
  id: string;
  php_version_id: string;
  settings_revision: number;
  settings: { php: Pool; mode?: string };
};
const props = defineProps<{
  release: string;
  sites: { name: string; id: string; domain: string }[];
  site: string;
  canManageLogs?: boolean;
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
}>();
const emit = defineEmits<{
  choose: [id: string];
  submitted: [job: string];
  busy: [value: boolean];
}>();
const inherited=ref(false)
const budget = ref<number>();
const custom = computed(() => budget.value && draft.value ? fpmPlan(budget.value, draft.value.memory_mb) : undefined);
const source = ref("");
const sources = computed(() => props.sites.filter(s => s.id !== props.site));
const sourceLoading = ref(false);
const copiedFrom = ref("");
const sourceError = ref("");
const budgets = [256, 512, 1024, 2048, 4096, 8192, 16384];
const fields = ["max_children", "max_requests", "start_servers", "min_spare_servers", "max_spare_servers"] as const;
function setting(pool: Pool, key: typeof fields[number]) {
  if (key === "max_children" || key === "max_requests") return pool[key];
  return pool.process_manager === "dynamic" ? pool.dynamic_spare?.[key] ?? "自动" : "—";
}
const changes = computed(() => {
  const a = snapshot.value?.settings.php, b = draft.value;
  if (!a || !b) return [];
  const rows = fields.map(key => ({ key: "pm." + key, before: String(setting(a, key)), after: String(setting(b, key) ?? "未填写") }));
  rows.unshift({key: "pm", before: a.process_manager || "ondemand", after: b.process_manager || "ondemand"});
  rows.push({key: "独立状态采集", before: a.fpm_status ? "开启" : "关闭", after: b.fpm_status ? "开启" : "关闭"});
  rows.push({key: "慢请求阈值", before: (a.slow_log_seconds || 0) + " 秒", after: (b.slow_log_seconds || 0) + " 秒"});
  return rows.filter(row => row.before !== row.after);
});
async function copyPool() {
  const from = sources.value.find(s => s.id === source.value);
  if (!from || busy.value || sourceLoading.value || !draft.value) return;
  const seq = epoch, previous = JSON.stringify(draft.value);
  sourceError.value = copiedFrom.value = "";
  sourceLoading.value = true;
  try {
    const record = await props.api<Site>("/sites/" + from.id + "/settings");
    if (seq !== epoch || !draft.value || source.value !== from.id) return;
    if (previous !== JSON.stringify(draft.value)) throw Error("目标参数已更改，请重新读取来源。");
    const php = record.settings?.php;
    if (!sources.value.some(s => s.id === from.id) || record.id !== from.id || record.php_version_id !== props.release ||
        (record.settings?.mode && record.settings.mode !== "files") || !php || fpmError(php) ||
        !["dynamic", "ondemand"].includes(php.process_manager || "ondemand")) throw Error("来源站点无可用的独立 FPM 设置。");
    // 只复制进程参数，目标站点的内存、会话、扩展与路径保持不变。
    const spare = php.dynamic_spare;
    Object.assign(draft.value, {
      max_children: php.max_children, max_requests: php.max_requests, process_manager: php.process_manager || "ondemand",
      dynamic_spare: spare && { start_servers: spare.start_servers, min_spare_servers: spare.min_spare_servers, max_spare_servers: spare.max_spare_servers },
    });
    plan.value = 0;
    copiedFrom.value = from.domain;
  } catch (e) {
    if (seq === epoch) sourceError.value = (e as Error).message;
  } finally {
    if (seq === epoch) sourceLoading.value = false;
  }
}
const snapshot = ref<Site>(),
  draft = ref<Pool>();
const loading = ref(false),
  busy = ref(false),
  error = ref(""),
  plan = ref(0);
let epoch = 0;
const actual = computed(() => props.sites.find((s) => s.id === props.site));
const problem = computed(() => (draft.value ? fpmError(draft.value) : ""));
const changed = computed(() => changes.value.length > 0);
function reset() {
  source.value = copiedFrom.value = sourceError.value = "";
  plan.value = 0;
  budget.value = undefined;
  if (snapshot.value)
    draft.value = JSON.parse(JSON.stringify(snapshot.value.settings.php));
}
async function read() {
  const seq = ++epoch;
  const { site, release } = props;
  sourceLoading.value = false;
  snapshot.value = undefined;
  draft.value = undefined;
  loading.value = false;
  error.value = "";
  if (!actual.value || !site) return;
  loading.value = true;
  try {
    const record = await props.api<Site>("/sites/" + site + "/settings");
    if (seq !== epoch) return;
    if (
      record.id !== site ||
      record.php_version_id !== release ||
      !record.settings ||
      (record.settings.mode && record.settings.mode !== "files") ||
      !Number.isInteger(record.settings_revision)
    )
      throw Error("网站或 PHP 版本已变化，请重新选择。");
    inherited.value=!record.settings.php
    if(inherited.value){
      const defaults={memory_mb:128,max_execution_seconds:60,upload_mb:2,post_mb:8,timezone:"UTC",display_errors:false,process_manager:"ondemand" as const,max_children:3,max_requests:500}
      record.settings.php=defaults
    }
    snapshot.value = record;
    reset();
  } catch (e) {
    if (seq === epoch) error.value = (e as Error).message;
  } finally {
    if (seq === epoch) loading.value = false;
  }
}
function applyPlan(amount: number) {
  if (!draft.value || busy.value || sourceLoading.value) return;
  if (!amount) { plan.value = 0; return; }
  const next = fpmPlan(amount, draft.value.memory_mb);
  if (!next) return;
  copiedFrom.value = sourceError.value = "";
  plan.value = budgets.includes(amount) ? amount : 0;
  Object.assign(draft.value, next);
}
function spare(enabled: unknown) {
  if (!draft.value) return;
  plan.value = 0;
  draft.value.dynamic_spare = enabled
    ? { min_spare_servers: 1, start_servers: 1, max_spare_servers: 1 }
    : undefined;
}
async function save() {
  const old = snapshot.value;
  if (
    !draft.value ||
    !old ||
    sourceLoading.value ||
    problem.value ||
    !changed.value ||
    busy.value ||
    !actual.value
  )
    return;
  const seq = epoch,
    site = props.site,
    release = props.release;
  const key = JSON.stringify(draft.value);
  const current = () =>
    seq === epoch &&
    site === props.site &&
    release === props.release &&
    !!actual.value &&
    key === JSON.stringify(draft.value);
  const settings = { ...old.settings, php: JSON.parse(key) };
  const path = "/sites/" + site + "/settings";
  busy.value = true;
  emit("busy", true);
  error.value = "";
  try {
    const result = await saveWebsiteConfiguration(
      { siteId: site, revision: old.settings_revision, settings },
      {
        current,
        preview: async (body) => {
          const out = await props.api<
            WebsitePreviewReceipt & { php_candidate?: string }
          >(path + "/preview", "POST", body);
          if (!current() || typeof out.php_candidate !== "string" || !out.php_candidate.trim())
            throw Error("站点已变更或未生成 FPM 配置，未提交。");
          const lines = out.php_candidate.split(/\r?\n/).filter(line =>
            /^\s*pm(?:\.(?:max_children|max_requests|start_servers|min_spare_servers|max_spare_servers|status_listen))?\s*=/.test(line));
          if (!!settings.php.fpm_status !== lines.some(line => line.startsWith("pm.status_listen = ")))
            throw Error("状态采集设置与候选配置不符，请刷新后核对。");
          const statusNote = settings.php.fpm_status ? "独立状态采集按需启动辅助进程。" : old.settings.php.fpm_status ? "关闭独立状态采集。" : "";
          const slowNote = (settings.php.slow_log_seconds || 0) === (old.settings.php.slow_log_seconds || 0) ? "" :
            settings.php.slow_log_seconds ? "慢请求阈值调整为 " + settings.php.slow_log_seconds + " 秒，将记录调用栈。" : "关闭慢请求日志。";
          const message = statusNote + slowNote + (inherited.value?"该站点正在继承 PHP 参数。本次将首次写入独立配置，包含内存 128 MiB、执行 60 秒、上传 2 MiB、POST 8 MiB、UTC 时区和关闭错误显示。":"")+"将更新 " +
              actual.value!.domain +
              " 的 PHP-FPM，最多 " +
              settings.php.max_children +
              " 个子进程，每个处理 " +
              settings.php.max_requests +
              " 次请求后回收。仅影响该站点，应用时可能短暂中断请求。";
          const confirmed = await ElMessageBox.confirm(
            h("div", [h("p", message), lines.length ? h("pre", { class: "fpm-preview" }, lines.join("\n")) : null]),
            "应用站点进程设置",
            {
              type: "warning",
              confirmButtonText: "确认应用",
              cancelButtonText: "取消",
            },
          ).then(
            () => true,
            () => false,
          );
          if (!confirmed) throw Error("已取消，未提交设置。");
          return out;
        },
        commit: (body) => props.api<{ job_id: string }>(path, "POST", body),
      },
    );
    if (!/^[0-9a-f]{32}$/.test(result.job_id))
      throw Error("任务回执异常，请先核对任务列表。");
    if (seq === epoch) emit("submitted", result.job_id);
  } catch (e) {
    if (seq === epoch) error.value = (e as Error).message;
  } finally {
    busy.value = false;
    emit("busy", false);
  }
}
watch([() => props.site, () => props.release, () => !!actual.value], read, {
  immediate: true,
});
onBeforeUnmount(() => {
  epoch++;
  emit("busy", false);
});
</script>
<template>
  <div v-loading="loading" class="fpm-tune">
    <el-empty v-if="!sites.length" description="此版本尚未关联 PHP-FPM 网站" />
    <template v-else>
      <div class="svc-tools">
        <span>当前网站</span>
        <el-select
          aria-label="性能调整站点"
          :model-value="site"
          :disabled="busy"
          @change="emit('choose', $event)"
        >
          <el-option
            v-for="s in sites"
            :key="s.id"
            :value="s.id"
            :label="s.domain"
          />
        </el-select>
        <el-button @click="read" :disabled="busy">重新读取</el-button>
      </div>
      <el-alert v-if="error" :title="error" type="warning" :closable="false" />
      <template v-if="draft">
        <el-alert v-if="inherited" type="info" :closable="false" title="本站暂未单独配置 PHP。首次保存会同时设置内存 128 MiB、执行 60 秒、上传 2 MiB、POST 8 MiB、UTC 时区并关闭错误显示。"/>
        <el-form
          label-position="left"
          label-width="178px"
          :disabled="busy || sourceLoading"
          class="svc-fields"
        >
          <el-form-item label="并发方案">
            <el-select
              :model-value="plan"
              aria-label="并发方案"
              @change="(value: number) => { budget = undefined; applyPlan(value) }"
            >
              <el-option :value="0" label="自定义" />
              <el-option
                v-for="v of budgets"
                :key="v"
                :label="'本站预算 ' + v + ' MiB'"
                :value="v"
                :disabled="draft.memory_mb > v"
              /> </el-select
            ><span>按本站单次脚本内存上限估算</span>
          </el-form-item>
          <el-form-item label="自定预算">
            <el-input-number v-model="budget" aria-label="本站内存预算 MiB" :min="1" :max="1048576" :precision="0" placeholder="MiB" />
            <span v-if="budget">{{ custom ? '动态模式 · ' + custom.max_children + ' 个子进程' : '预算低于单次脚本上限' }}</span>
            <el-button :disabled="!custom" @click="applyPlan(budget!)">按预算预填</el-button>
          </el-form-item>
          <el-form-item v-if="sources.length" label="复用进程参数">
            <el-select v-model="source" aria-label="来源网站" placeholder="选择同版本网站" filterable @change="sourceError = copiedFrom = ''">
              <el-option v-for="item in sources" :key="item.id" :value="item.id" :label="item.domain" />
            </el-select>
            <el-button :loading="sourceLoading" :disabled="!source" @click="copyPool">读取并预填</el-button>
            <span>仅复制 pm 参数</span>
          </el-form-item>
          <p v-if="sourceError" role="alert">{{sourceError}}</p>
          <p v-else-if="copiedFrom" role="status">已从 {{copiedFrom}} 预填，尚未保存。</p>
          <el-form-item label="运行模式">
            <el-select
              v-model="draft.process_manager"
              aria-label="运行模式"
              placeholder="按需"
              @change="spare(false)"
            >
              <el-option value="ondemand" label="按需 · ondemand" /><el-option
                value="dynamic"
                label="动态 · dynamic"
              /> </el-select
            ><span>本站独立 Unix 套接字</span>
          </el-form-item>
          <el-form-item v-if="release.startsWith('php-8.')" label="独立状态采集">
            <el-switch v-model="draft.fpm_status" aria-label="独立状态采集"/>
            <span>按需启动辅助进程，单独读取业务池计数</span>
          </el-form-item>
          <el-form-item v-if="canManageLogs" label="慢请求阈值">
            <el-input-number :model-value="draft.slow_log_seconds || 0" :min="0" :max="300" :precision="0"
              aria-label="慢请求阈值秒" @update:model-value="(n: number | undefined) => { if (draft) draft.slow_log_seconds = n || 0; }"/>
            <span>秒，0 关闭慢日志，启用后记录调用栈</span>
          </el-form-item>
          <el-form-item label="max_children"
            ><el-input-number
              v-model="draft.max_children"
              aria-label="最大子进程"
              :min="1"
              :max="32"
              :precision="0"
              @change="plan = 0"
            /><span>最大子进程数，最多 32 个</span></el-form-item
          >
          <el-form-item label="max_requests"
            ><el-input-number
              v-model="draft.max_requests"
              aria-label="回收请求数"
              :min="1"
              :max="10000"
              :precision="0"
            /><span>每个子进程处理多少次请求后回收</span></el-form-item
          >
          <el-form-item
            v-if="draft.process_manager === 'dynamic'"
            label="空闲子进程"
            ><el-switch
              :model-value="!!draft.dynamic_spare"
              aria-label="自定义空闲子进程"
              @change="spare"
            /><span>{{
              draft.dynamic_spare ? "手动配置" : "采用站点默认值"
            }}</span></el-form-item
          >
          <template v-if="draft.dynamic_spare">
            <el-form-item
              v-for="(description, key) in {
                start_servers: '启动进程数',
                min_spare_servers: '最少空闲进程',
                max_spare_servers: '最多空闲进程',
              }"
              :key="key"
              :label="key"
            >
              <el-input-number
                v-model="draft.dynamic_spare[key]"
                :aria-label="description"
                :min="1"
                :max="draft.max_children"
                :precision="0"
                @change="plan = 0"
              /><span>{{ description }}</span>
            </el-form-item>
          </template>
        </el-form>
        <el-alert
          v-if="problem"
          type="warning"
          :title="problem"
          :closable="false"
        />
        <p v-else class="svc-tip">
          脚本内存上限合计 {{ draft.max_children }} × {{ draft.memory_mb }} MiB
          =
          {{
            draft.max_children * draft.memory_mb
          }}
          MiB。实际用量还受扩展和系统开销影响，请为其他站点及数据库留出内存。
        </p>
        <div v-if="changes.length" class="svc-review" aria-label="FPM 参数变化">
          <div v-for="row in changes" :key="row.key"><code>{{ row.key }}</code><span>{{ row.before }}</span><span>→ {{ row.after }}</span></div>
        </div>
        <div class="svc-actions svc-save">
          <el-button
            type="primary"
            :loading="busy"
            :disabled="!!problem || !changed || sourceLoading"
            @click="save"
            >校验并保存</el-button
          ><el-button :disabled="busy || sourceLoading || !changed" @click="reset"
            >撤销更改</el-button
          >
        </div>
      </template>
    </template>
  </div>
</template>
