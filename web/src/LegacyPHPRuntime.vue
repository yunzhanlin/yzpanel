<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { PanelResponseError } from "./readJSONResponse";
import { ElMessageBox } from "element-plus";
import ComposeServiceControls from "./ComposeServiceControls.vue";
import { formatPanelDateTime } from "./panelTime";

const fields = {
  memory_limit: "内存上限",
  upload_max_filesize: "单文件上传上限",
  post_max_size: "POST 上限",
  max_execution_time: "脚本执行上限（秒）",
  max_input_vars: "输入变量上限",
} as const;

interface RuntimeReport {
  configuration_sha256?: string;
  managed_modules?: string[];
  module_options?: string[];
  pool?: { workers:number; rss_kib:number; queue:number|null; status?:{"idle-processes":number;"active-processes":number;"accepted-conn":number;"slow-requests":number;
    "max-active-processes"?:number; "max-children-reached"?:number; "max-listen-queue"?:number;
    "listen-queue-len"?:number; "start-time"?:number } };
  project_id: string;
  template_id: string;
  image: string;
  observed_at: string;
  runtime: { version: string; extensions: string[] };
  limits: Record<keyof typeof fields, string>;
}

const props = defineProps<{
  project: { id: string; name: string; template_id?: string; state?: string };
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  busy?: boolean;
  canReadRuntime: boolean;
}>();
const emit = defineEmits<{ close: []; service: [action: "start" | "stop" | "restart"]; logs: [] }>();
const tab = ref("service");
const loading = ref(false);
const error = ref("");
const query = ref("");
const report = ref<RuntimeReport>();
const serviceName = computed(() => props.project.template_id?.startsWith("php-legacy-80") ? "PHP 8.0" : "PHP 8.1");
const compatibilityModules = computed(() => ["calendar", "gettext"].map(name => ({
  name, loaded: report.value?.runtime.extensions.includes(name) === true,
})));
const extensions = computed(() => {
  const needle = query.value.trim().toLocaleLowerCase();
  return report.value?.runtime.extensions.filter(name => name.toLocaleLowerCase().includes(needle)) || [];
});
const descriptions: Record<string, string> = {
  calendar: "日历与日期换算",
  gettext: "多语言消息翻译",
  shmop: "共享内存读写",
  sysvsem: "进程信号量",
};
interface ExtensionJob { job_id: string; project_id: string; state: string; message?: string; error?: string }
const working = ref(false), progress = ref(""), taskID = ref("");
let disposed = false;
async function changeModule(name: string) {
  const before = report.value;
  if (working.value || !before?.module_options?.includes(name) || !before.configuration_sha256) return;
  const next = new Set(before.managed_modules);
  const removing = next.has(name);
  if (removing) next.delete(name);
  else next.add(name);
  const action = removing ? "卸载" : "安装";
  try {
    await ElMessageBox.confirm(`${props.project.name} 将${action} ${name}。重建 PHP 和网站容器时访问短暂中断，保留原站点卷。`, action + " PHP 扩展", {type:"warning",confirmButtonText:action,cancelButtonText:"取消"});
  } catch { return; }
  if (disposed || working.value || before !== report.value || !props.canReadRuntime || props.project.id !== before.project_id) return;
  working.value = true;
  progress.value = "提交扩展任务";
  error.value = taskID.value = "";
  try {
    const op = await props.api<ExtensionJob>(`/docker/projects/${before.project_id}/legacy-php-extensions`, "POST", {
      name: props.project.name, expected_sha256: before.configuration_sha256, modules: [...next].sort(),
    });
    if (!/^[a-f0-9]{32}$/.test(op.job_id) || op.project_id !== before.project_id) throw Error("任务身份不符");
    taskID.value = op.job_id;
    for (let i=0;i<210;i++) {
      await new Promise(resolve => setTimeout(resolve, 2000));
      if (disposed || !props.canReadRuntime) return;
      let job: ExtensionJob;
      try {
        job = await props.api<ExtensionJob>("/docker/jobs/" + op.job_id);
      } catch (e) {
        if (e instanceof PanelResponseError && [502, 503, 504].includes(e.status)) {
          progress.value = "等待原任务回执";
          continue;
        }
        throw e;
      }
      if (job.project_id !== op.project_id || job.job_id !== op.job_id) throw Error("原任务身份不符");
      progress.value = job.message || "等待执行";
      if (job.state === "succeeded") {
        await refresh();
        const actual = report.value;
        if (!actual || actual.runtime.extensions.includes(name) === removing) throw Error("任务已结束，扩展状态待核对");
        progress.value = name+" 已"+action;
        return;
      }
      if (!["queued","running"].includes(job.state)) throw Error(job.error || "扩展任务未完成");
    }
    throw Error("任务仍在处理，请按任务编号查询");
  } catch (e) {
    progress.value = "";
    error.value = e instanceof Error ? e.message : "扩展状态待核对";
  } finally { working.value = false; }
}
let generation = 0;

async function refresh() {
  const ticket = ++generation;
  report.value = undefined;
  error.value = "";
  loading.value = props.project.state === "running" && props.canReadRuntime && tab.value !== "service";
  if (!loading.value) return;
  const { id, template_id } = props.project;
  try {
    const out = await props.api<RuntimeReport>(`/docker/projects/${id}/legacy-php-runtime${tab.value==="pool"?"?pool=1":""}`);
    if (ticket !== generation) return;
    if (out.project_id !== id || out.template_id !== template_id || !/@sha256:[a-f0-9]{64}$/.test(out.image) ||
        !Number.isFinite(Date.parse(out.observed_at)) || !out.runtime?.version.startsWith(serviceName.value.slice(4) + ".") ||
        !Array.isArray(out.runtime.extensions) || !out.runtime.extensions.length || out.runtime.extensions.length > 128 ||
        out.runtime.extensions.some(name => typeof name !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_ .+-]{0,49}$/.test(name)) ||
        !out.limits || !Object.keys(fields).every(key => typeof out.limits[key as keyof typeof fields] === "string" &&
          /^(-1|[0-9]{1,12}[kKmMgG]?)$/.test(out.limits[key as keyof typeof fields]))) {
      throw new Error("运行详情与当前 PHP 项目不符");
    }
    report.value = out;
  } catch (cause) {
    if (ticket === generation) error.value = cause instanceof Error ? cause.message : "无法读取隔离 PHP 运行详情";
  } finally {
    if (ticket === generation) loading.value = false;
  }
}

watch([() => props.project.id, () => props.project.state, () => props.canReadRuntime, tab], refresh, { immediate: true });
onBeforeUnmount(() => { disposed = true; generation++; });
</script>

<template>
  <el-dialog :model-value="true" :title="project.name + ' · ' + serviceName + ' 管理'" width="min(740px, 94vw)"
    append-to-body @update:model-value="(visible: boolean) => { if (!visible) emit('close'); }">
    <el-tabs v-model="tab">
      <el-tab-pane label="服务" name="service">
        <ComposeServiceControls :service-name="serviceName" impact="会短暂中断此项目的网站请求。"
          :project="project" :busy="busy || working" @service="value => emit('service', value)" @logs="emit('logs')" />
      </el-tab-pane>
      <el-tab-pane v-if="canReadRuntime" label="安装扩展" name="modules">
        <p v-if="project.state !== 'running'">启动项目后可管理扩展。</p>
        <p v-else-if="loading" role="status">读取扩展状态…</p>
        <p v-else-if="report && !report.module_options?.length">当前镜像不支持独立扩展管理。</p>
        <template v-else-if="report">
          <p>使用固定镜像内的源码编译。设置随项目保存，容器每次启动时重新构建所选扩展。</p>
          <el-table :data="report.module_options?.map(name => ({name}))" size="small">
            <el-table-column prop="name" label="扩展" min-width="100" />
            <el-table-column label="用途" min-width="132"><template #default="{ row }">{{ descriptions[row.name] }}</template></el-table-column>
            <el-table-column label="当前状态" width="100"><template #default="{ row }">{{ report.runtime.extensions.includes(row.name) ? '已加载' : '未加载' }}</template></el-table-column>
            <el-table-column label="操作" width="90"><template #default="{ row }">
              <el-button link type="primary" :disabled="busy || working" @click="changeModule(row.name)">{{ report.managed_modules?.includes(row.name) ? '卸载' : '安装' }}</el-button>
            </template></el-table-column>
          </el-table>
        </template>
        <p v-if="progress" role="status">{{ progress }}</p>
        <el-alert v-if="error" type="error" :title="error" :closable="false" />
        <p v-if="taskID">任务编号 <code>{{ taskID }}</code></p>
        <el-button :disabled="working || loading" @click="refresh">刷新扩展</el-button>
      </el-tab-pane>
      <el-tab-pane v-if="canReadRuntime" label="PHP 信息" name="runtime">
        <p v-if="loading" role="status">正在核对当前容器的 PHP 版本和扩展…</p>
        <el-alert v-if="error" type="error" :title="error" :closable="false" />
        <p v-if="project.state !== 'running'">启动项目后可读取实际运行详情。</p>
        <template v-if="report">
          <dl class="php-values">
            <dt>实际版本</dt><dd>{{ report.runtime.version }}</dd>
            <dt>扩展包</dt>
            <dd><span v-for="item in compatibilityModules" :key="item.name" class="php-extra">
              {{ item.name }} · {{ item.loaded ? '已加载' : '未加载' }}
            </span></dd>
            <dt>运行镜像</dt><dd><code>{{ report.image }}</code></dd>
            <dt>检查时间</dt><dd>{{ formatPanelDateTime(report.observed_at) }}</dd>
          </dl>
          <p v-if="project.template_id?.endsWith('-compat3') && compatibilityModules.some(item=>!item.loaded)" role="alert">扩展加载不完整，请核对容器日志。</p>
          <p v-else-if="compatibilityModules.some(item=>!item.loaded)">可在「安装扩展」查看本项目支持的扩展。</p>
          <el-input v-model="query" clearable aria-label="搜索 PHP 扩展" placeholder="搜索已加载扩展" />
          <div class="php-extensions" aria-label="已加载的 PHP 扩展">
            <el-tag v-for="name in extensions" :key="name" type="info" effect="plain">{{ name }}</el-tag>
            <p v-if="!extensions.length">当前没有匹配的扩展。</p>
          </div>
        </template>
        <el-button v-if="project.state === 'running'" :loading="loading" @click="refresh">刷新详情</el-button>
      </el-tab-pane>
      <el-tab-pane v-if="canReadRuntime" label="负载状态" name="pool">
        <p v-if="loading" role="status">正在读取 FPM 进程…</p>
        <el-alert v-else-if="error" type="error" :title="error" :closable="false" />
        <p v-else-if="project.state !== 'running'">项目未运行</p>
        <dl v-else-if="report?.pool" class="php-values" aria-label="容器 FPM 负载">
          <dt>工作进程</dt><dd>{{ report.pool.workers }}</dd>
          <dt>空闲进程</dt><dd>{{ report.pool.status?.["idle-processes"] ?? "—" }}</dd>
          <dt>活跃进程</dt><dd>{{ report.pool.status?.["active-processes"] ?? "—" }}</dd>
          <dt>累计请求</dt><dd>{{ report.pool.status?.["accepted-conn"] ?? "—" }}</dd>
          <dt>慢请求</dt><dd>{{ report.pool.status?.["slow-requests"] ?? "—" }}</dd>
          <dt>请求队列</dt><dd>{{ report.pool.queue ?? '—' }}</dd>
          <dt>工作进程 RSS 合计</dt><dd>{{ (report.pool.rss_kib / 1024).toFixed(1) }} MiB</dd>
          <dt>最大活跃进程</dt><dd>{{ report.pool.status?.["max-active-processes"] ?? "—" }}</dd>
          <dt>达到进程上限次数</dt><dd>{{ report.pool.status?.["max-children-reached"] ?? "—" }}</dd>
          <dt>队列历史峰值</dt><dd>{{ report.pool.status?.["max-listen-queue"] ?? "—" }}</dd>
          <dt>队列监听上限</dt><dd>{{ report.pool.status?.["listen-queue-len"] || "—" }}</dd>
          <dt>业务池启动时间</dt><dd>{{ report.pool.status?.["start-time"] ? formatPanelDateTime(report.pool.status["start-time"] * 1000) : "—" }}</dd>
          <dt>采样时间</dt><dd>{{ formatPanelDateTime(report.observed_at) }}</dd>
        </dl>
        <p v-else>无法核对 FPM 进程池</p>
        <p v-if="report?.pool && !report.pool.status">FPM 状态采样未完成，请刷新重试。</p>
        <p>队列取自容器内 9000 端口。RSS 合计可能重复计算共享内存。活跃进程和累计请求包含本次采样。未启用慢日志时，慢请求计数不反映实际延迟。</p>
        <el-button v-if="project.state === 'running'" :loading="loading" @click="refresh">刷新负载</el-button>
      </el-tab-pane>
      <el-tab-pane v-if="canReadRuntime" label="PHP 配置" name="configuration">
        <p v-if="loading" role="status">正在读取容器 PHP 配置…</p>
        <el-alert v-if="error" type="error" :title="error" :closable="false" />
        <p v-if="project.state !== 'running'">启动项目后可读取实际配置。</p>
        <template v-if="report">
          <p>这些值由容器内 PHP 命令读取。网站单独设置可能覆盖此处的值。</p>
          <dl class="php-values">
            <template v-for="(label, key) in fields" :key="key">
              <dt>{{ label }}</dt><dd>{{ report.limits[key] }}</dd>
            </template>
          </dl>
        </template>
        <el-button v-if="project.state === 'running'" :loading="loading" @click="refresh">刷新配置</el-button>
      </el-tab-pane>
    </el-tabs>
  </el-dialog>
</template>

<style scoped>
.php-extra { display:inline-block; margin-right:14px; }
.php-values { display: grid; grid-template-columns: minmax(0, 11rem) minmax(0, 1fr); gap: 8px 12px; }
.php-values dd { margin: 0; overflow-wrap: anywhere; }
.php-extensions { display: flex; flex-wrap: wrap; gap: 6px; margin: 12px 0; }
@media (max-width: 480px) { .php-values { grid-template-columns: 1fr; gap: 5px; } }
</style>
